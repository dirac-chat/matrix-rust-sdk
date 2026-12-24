// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2025 The Matrix.org Foundation C.I.C.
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

//! The Redecryptor (affectionately known as R2D2) is a layer and long-running
//! background task which handles redecryption of events in case we couldn't
//! decrypt them immediately.
//!
//! There are various reasons why a room key might not be available immediately
//! when the event becomes available:
//!     - The to-device message containing the room key just arrives late, i.e.
//!       after the room event.
//!     - The event is a historic event and we need to first download the room
//!       key from the backup.
//!     - The event is a historic event in a previously unjoined room, we need
//!       to receive historic room keys as defined in [MSC3061].
//!
//! R2D2 listens to the [`OlmMachine`] for received room keys and new
//! m.room_key.withheld events.
//!
//! If a new room key has been received, it attempts to find any UTDs in the
//! [`EventCache`]. If R2D2 decrypts any UTDs from the event cache, it will
//! replace the events in the cache and send out new [`RoomEventCacheUpdate`]s
//! to any of its listeners.
//!
//! If a new withheld info has been received, it attempts to find any relevant
//! events and updates the [`EncryptionInfo`] of an event.
//!
//! There's an additional gotcha: the [`OlmMachine`] might get recreated by
//! calls to [`BaseClient::regenerate_olm()`]. When this happens, we will
//! receive a `None` on the room keys stream and we need to re-listen to it.
//!
//! Another gotcha is that room keys might be received on another process if the
//! [`Client`] is operating on a Apple iOS device. A separate process is used
//! in this case to receive push notifications. In this case, the room key will
//! be received and R2D2 won't get notified about it. To work around this,
//! decryption requests can be explicitly sent to R2D2.
//!
//! The final gotcha is that a room key might be received just in between the
//! time the event was initially tried to be decrypted and the time it took to
//! persist it in the event cache. To handle this race condition, R2D2 listens
//! to the event cache and attempts to decrypt any UTDs the event cache
//! persists.
//!
//! In the graph below, the Timeline block is meant to be the `Timeline` from
//! the `matrix-sdk-ui` crate, but it could be any other listener that
//! subscribes to [`RedecryptorReport`] stream.
//!
//! ```markdown
//! 
//!      .----------------------.
//!     |                        |
//!     |      Beeb, boop!       |
//!     |                        .
//!      ----------------------._ \
//!                               -;  _____
//!                                 .`/L|__`.
//!                                / =[_]O|` \
//!                                |"+_____":|
//!                              __:='|____`-:__
//!                             ||[] ||====|| []||
//!                             ||[] ||====|| []||
//!                             |:== ||====|| ==:|
//!                             ||[] ||====|| []||
//!                             ||[] ||====|| []||
//!                            _||_  ||====||  _||_
//!                           (====) |:====:| (====)
//!                            }--{  | |  | |  }--{
//!                           (____) |_|  |_| (____)
//!
//!                              ┌─────────────┐
//!                              │             │
//!                  ┌───────────┤   Timeline  │◄────────────┐
//!                  │           │             │             │
//!                  │           └──────▲──────┘             │
//!                  │                  │                    │
//!                  │                  │                    │
//!                  │                  │                    │
//!              Decryption             │                Redecryptor
//!                request              │                  report
//!                  │        RoomEventCacheUpdates          │
//!                  │                  │                    │
//!                  │                  │                    │
//!                  │      ┌───────────┴───────────┐        │
//!                  │      │                       │        │
//!                  └──────►         R2D2          │────────┘
//!                         │                       │
//!                         └──▲─────────────────▲──┘
//!                            │                 │
//!                            │                 │
//!                            │                 │
//!                         Received        Received room
//!                          events          keys stream
//!                            │                 │
//!                            │                 │
//!                            │                 │
//!                    ┌───────┴──────┐  ┌───────┴──────┐
//!                    │              │  │              │
//!                    │  Event Cache │  │  OlmMachine  │
//!                    │              │  │              │
//!                    └──────────────┘  └──────────────┘
//! ```
//!
//! [MSC3061]: https://github.com/matrix-org/matrix-spec/pull/1655#issuecomment-2213152255

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    mem,
    pin::pin,
    sync::{Arc, Weak},
};

use as_variant::as_variant;
use futures_core::Stream;
use futures_util::{FutureExt, StreamExt, future::try_join_all};
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_base::deserialized_responses::UnableToDecryptReason;
#[cfg(doc)]
use matrix_sdk_base::{BaseClient, crypto::OlmMachine};
use matrix_sdk_base::{
    crypto::{
        store::types::{RoomKeyInfo, RoomKeyWithheldInfo},
        types::events::room::encrypted::EncryptedEvent,
    },
    deserialized_responses::{
        DecryptedRoomEvent, DeviceLinkProblem, TimelineEvent, TimelineEventKind, VerificationLevel,
        VerificationState,
    },
    locks::Mutex,
    task_monitor::BackgroundTaskHandle,
    timer,
};
#[cfg(doc)]
use matrix_sdk_common::deserialized_responses::EncryptionInfo;
use ruma::{
    OwnedEventId, OwnedRoomId, RoomId,
    events::{
        AnyMessageLikeEvent, AnySyncTimelineEvent, AnyTimelineEvent, MessageLikeEvent,
        room::{encrypted::OriginalSyncRoomEncryptedEvent, message::MessageType},
    },
    push::Action,
    serde::Raw,
};
use tokio::sync::{
    Notify,
    broadcast::{self, Sender},
    mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
};
use tokio_stream::wrappers::{
    BroadcastStream, UnboundedReceiverStream, errors::BroadcastStreamRecvError,
};
use tracing::{error, info, instrument, trace, warn};

#[cfg(doc)]
use super::RoomEventCache;
use super::{
    EventCache, EventCacheError, EventCacheInner, EventsOrigin, RoomEventCacheGenericUpdate,
    RoomEventCacheUpdate, TimelineVectorDiffs,
    caches::{
        EventLocation,
        room::{LinkedChunkUpdateSender, RoomEventCacheLinkedChunkUpdate},
        thread::SummaryChange,
    },
};
use crate::{Client, Result, Room, encryption::backups::BackupState, room::PushContext};

type SessionId<'a> = &'a str;
type OwnedSessionId = String;

type EventIdAndUtd = (OwnedEventId, Raw<AnySyncTimelineEvent>);
type EventIdAndEvent = (OwnedEventId, DecryptedRoomEvent);

#[cfg(feature = "testing")]
impl EventCache {
    /// Retry the snapshot a caller took before the current cache contents.
    pub async fn retry_stored_ciphertext_for_testing(
        &self,
        room_id: &RoomId,
        event_id: OwnedEventId,
        raw: Raw<AnySyncTimelineEvent>,
    ) -> Result<(), EventCacheError> {
        self.inner.retry_decryption_for_events(room_id, vec![(event_id, raw)]).await
    }
}

#[derive(Clone)]
pub(super) struct ResolvedUtd {
    pub event_id: OwnedEventId,
    decrypted_event: DecryptedRoomEvent,
    actions: Option<Vec<Action>>,
}

#[derive(Clone)]
pub(super) enum MaybeResolvedEvent {
    NotYet(ResolvedUtd),
    Resolved(TimelineEvent),
    /// Changed for Dirac: the room's copy was redacted after the copy that
    /// was decrypted had been read. The decrypted content must not come
    /// back, in this cache or in another one that still holds the old copy.
    Redacted(TimelineEvent),
}

/// Changed for Dirac: whether `event` is the redacted form of an event.
pub(super) fn is_redacted(event: &TimelineEvent) -> bool {
    #[derive(serde::Deserialize)]
    struct Unsigned {
        #[serde(default)]
        redacted_because: Option<serde::de::IgnoredAny>,
    }

    matches!(
        event.raw().get_field::<Unsigned>("unsigned"),
        Ok(Some(Unsigned { redacted_because: Some(_) }))
    )
}

fn is_verification_request(event: &AnyMessageLikeEvent) -> bool {
    matches!(
        event,
        AnyMessageLikeEvent::RoomMessage(MessageLikeEvent::Original(original))
            if matches!(original.content.msgtype, MessageType::VerificationRequest(_))
    )
}

pub(super) fn late_verification_event(
    event: &Raw<AnyTimelineEvent>,
) -> Option<AnyMessageLikeEvent> {
    let Ok(event) = event.deserialize() else { return None };
    if event.is_redacted() {
        return None;
    }
    let AnyTimelineEvent::MessageLike(event) = event else {
        return None;
    };
    (is_verification_request(&event)
        || matches!(
            event,
            AnyMessageLikeEvent::KeyVerificationReady(_)
                | AnyMessageLikeEvent::KeyVerificationStart(_)
                | AnyMessageLikeEvent::KeyVerificationCancel(_)
                | AnyMessageLikeEvent::KeyVerificationAccept(_)
                | AnyMessageLikeEvent::KeyVerificationKey(_)
                | AnyMessageLikeEvent::KeyVerificationMac(_)
                | AnyMessageLikeEvent::KeyVerificationDone(_)
        ))
    .then_some(event)
}

impl MaybeResolvedEvent {
    pub fn try_resolve_event(self, mut unresolved_event: TimelineEvent) -> Self {
        match self {
            // Changed for Dirac: the result was prepared from a copy read
            // before a redaction reached the cache.
            Self::NotYet(_) if is_redacted(&unresolved_event) => Self::Redacted(unresolved_event),

            Self::NotYet(resolved_utd) => {
                // There is a race between the multiple sources of updates. It's
                // possible that two sources trigger a decryption for the same
                // event (for example, the room key stream and the event cache
                // updates). It is then likely that the event has been already
                // resolved. This race is fine, but we should avoid to replace
                // an event that has already been resolved as it is a
                // non-negligible operation.
                //
                // Note that a simple check like “event's kind is
                // `UnableToDecrypt`” is not enough. The event can already be
                // decrypted but its encryption info can change. So we must
                // ensure they are also different.
                if matches!(unresolved_event.kind, TimelineEventKind::UnableToDecrypt { .. })
                    || unresolved_event.encryption_info()
                        != Some(&resolved_utd.decrypted_event.encryption_info)
                {
                    unresolved_event.kind =
                        TimelineEventKind::Decrypted(resolved_utd.decrypted_event);

                    if let Some(actions) = resolved_utd.actions {
                        unresolved_event.set_push_actions(actions);
                    }

                    // The unresolved event becomes resolved :-].
                    Self::Resolved(unresolved_event)
                } else {
                    Self::NotYet(resolved_utd)
                }
            }

            Self::Resolved(event) => Self::Resolved(event),

            Self::Redacted(event) => Self::Redacted(event),
        }
    }

    pub fn as_resolved(&self) -> Option<&TimelineEvent> {
        if let Self::Resolved(event) = self { Some(event) } else { None }
    }

    pub fn event_id(&self) -> Option<&ruma::EventId> {
        match self {
            Self::NotYet(event) => Some(&event.event_id),
            Self::Resolved(event) | Self::Redacted(event) => event.event_id(),
        }
    }

    pub fn as_cache_replacement(&self) -> Option<&TimelineEvent> {
        match self {
            Self::NotYet(_) => None,
            Self::Resolved(event) | Self::Redacted(event) => Some(event),
        }
    }
}

/// The information sent across the channel to the long-running task requesting
/// that the supplied set of sessions be retried.
#[derive(Debug, Clone)]
pub struct DecryptionRetryRequest {
    /// The room ID of the room the events belong to.
    pub room_id: OwnedRoomId,
    /// Events that are not decrypted.
    pub utd_session_ids: BTreeSet<OwnedSessionId>,
    /// Events that are decrypted but might need to have their
    /// [`EncryptionInfo`] refreshed.
    pub refresh_info_session_ids: BTreeSet<OwnedSessionId>,
}

/// A report coming from the redecryptor.
#[derive(Debug, Clone)]
pub enum RedecryptorReport {
    /// Events which we were able to decrypt.
    ResolvedUtds {
        /// The room ID of the room the events belong to.
        room_id: OwnedRoomId,
        /// The list of event IDs of the decrypted events.
        events: BTreeSet<OwnedEventId>,
    },
    /// The redecryptor might have missed some room keys so it might not have
    /// re-decrypted events that are now decryptable.
    Lagging,
    /// A room key backup has become available.
    ///
    /// This means that components might want to tell R2D2 about events they
    /// care about to attempt a decryption.
    BackupAvailable,
}

pub(super) struct RedecryptorChannels {
    utd_reporter: Sender<RedecryptorReport>,
    /// Changed for Dirac: see [`EventCache::retry_undecryptable_in_memory`].
    rescan: Arc<Notify>,
    pub(super) decryption_request_sender: UnboundedSender<DecryptionRetryRequest>,
    pub(super) decryption_request_receiver:
        Mutex<Option<UnboundedReceiver<DecryptionRetryRequest>>>,
}

impl RedecryptorChannels {
    pub(super) fn new() -> Self {
        let (utd_reporter, _) = broadcast::channel(100);
        let (decryption_request_sender, decryption_request_receiver) = unbounded_channel();

        Self {
            utd_reporter,
            rescan: Arc::new(Notify::new()),
            decryption_request_sender,
            decryption_request_receiver: Mutex::new(Some(decryption_request_receiver)),
        }
    }
}

/// A function which can be used to filter and map [`TimelineEvent`]s into a
/// tuple of event ID and raw [`AnySyncTimelineEvent`].
///
/// The tuple can be used to attempt to redecrypt events.
fn filter_timeline_event_to_utd(
    event: TimelineEvent,
) -> Option<(OwnedEventId, Raw<AnySyncTimelineEvent>)> {
    let event_id = event.event_id().map(ToOwned::to_owned);

    // Only pick out events that are UTDs, get just the Raw event as this is
    // what the OlmMachine needs.
    let event = as_variant!(event.kind, TimelineEventKind::UnableToDecrypt { event, .. } => event);
    // Zip the event ID and event together so we don't have to pick out the
    // event ID again. We need the event ID to replace the event in the cache.
    event_id.zip(event)
}

/// A function which can be used to filter an map [`TimelineEvent`]s into a
/// tuple of event ID and [`DecryptedRoomEvent`].
///
/// The tuple can be used to attempt to update the encryption info of the
/// decrypted event.
fn filter_timeline_event_to_decrypted(
    event: TimelineEvent,
) -> Option<(OwnedEventId, DecryptedRoomEvent)> {
    let event_id = event.event_id().map(ToOwned::to_owned);

    let event = as_variant!(event.kind, TimelineEventKind::Decrypted(event) => event);
    // Zip the event ID and event together so we don't have to pick out the
    // event ID again. We need the event ID to replace the event in the cache.
    event_id.zip(event)
}

impl EventCacheInner {
    /// Retrieve a set of events that we weren't able to decrypt.
    ///
    /// # Arguments
    ///
    /// - `room_id` - The ID of the room where the events were sent to.
    /// - `session_ids` - The unique IDs of the room keys that were used to
    ///   encrypt the events.
    async fn all_encrypted_events(
        &self,
        room_id: &RoomId,
        session_ids: &BTreeSet<OwnedSessionId>,
    ) -> Result<Vec<EventIdAndUtd>, EventCacheError> {
        let caches = self.all_caches_for_room(room_id).await?;

        Ok(caches
            .all_events_of_type(Some("m.room.encrypted"), session_ids)
            .await?
            .filter_map(filter_timeline_event_to_utd)
            .collect())
    }

    /// Retrieve a set of events that we weren't able to decrypt from the memory
    /// of the event cache.
    async fn all_in_memory_encrypted_events(&self) -> BTreeMap<OwnedRoomId, Vec<EventIdAndUtd>> {
        let mut utds = BTreeMap::new();

        for (room_id, caches) in self.by_room.read().await.iter() {
            let room_utds: Vec<_> = caches
                .all_in_memory_events()
                .await
                .into_iter()
                .flatten()
                .filter_map(filter_timeline_event_to_utd)
                .collect();

            utds.insert(room_id.to_owned(), room_utds);
        }

        utds
    }

    async fn all_decrypted_events(
        &self,
        room_id: &RoomId,
        session_ids: &BTreeSet<OwnedSessionId>,
    ) -> Result<Vec<EventIdAndEvent>, EventCacheError> {
        let caches = self.all_caches_for_room(room_id).await?;

        Ok(caches
            .all_events_of_type(None, session_ids)
            .await?
            .filter_map(filter_timeline_event_to_decrypted)
            .collect())
    }

    async fn all_in_memory_decrypted_events(&self) -> BTreeMap<OwnedRoomId, Vec<EventIdAndEvent>> {
        let mut decrypted_events = BTreeMap::new();

        for (room_id, caches) in self.by_room.read().await.iter() {
            let room_utds: Vec<_> = caches
                .all_in_memory_events()
                .await
                .into_iter()
                .flatten()
                .filter_map(filter_timeline_event_to_decrypted)
                .collect();

            decrypted_events.insert(room_id.to_owned(), room_utds);
        }

        decrypted_events
    }

    /// Handle a chunk of events that we were previously unable to decrypt but
    /// have now successfully decrypted.
    ///
    /// This function will replace the existing UTD events in memory and the
    /// store and send out a [`RoomEventCacheUpdate`] for the newly decrypted
    /// events.
    ///
    /// # Arguments
    ///
    /// - `room_id` - The ID of the room where the events were sent to.
    /// - `events` - A chunk of events that were successfully decrypted.
    #[instrument(skip_all, fields(room_id))]
    async fn on_resolved_utds(
        &self,
        room_id: &RoomId,
        resolved_utds: Vec<ResolvedUtd>,
        admit_verification: bool,
    ) -> Result<(), EventCacheError> {
        if resolved_utds.is_empty() {
            trace!("No events were redecrypted or updated, nothing to replace");
            return Ok(());
        }

        timer!("Resolving UTDs");

        // Dirac: what the decrypted events say was redacted is kept before
        // any cache is changed or told of them.
        if let Some(room) = self.client().ok().and_then(|client| client.get_room(room_id)) {
            let rules = room.redaction_rules();
            let mut targets = BTreeSet::new();
            for resolved_utd in &resolved_utds {
                matrix_sdk_base::store::redaction_targets::targets_of_json(
                    resolved_utd.decrypted_event.event.json(),
                    &rules,
                    &mut targets,
                );
            }
            if !targets.is_empty() {
                let mut write =
                    matrix_sdk_base::store::redaction_targets::RedactionTargetsWrite::default();
                write.events.insert(room_id.to_owned(), targets);
                room.client()
                    .base_client()
                    .redaction_targets()
                    .record(write)
                    .await
                    .map_err(|error| EventCacheError::RedactionTargets(Arc::new(error)))?;
            }
        }

        let event_ids: BTreeSet<_> =
            resolved_utds.iter().map(|resolved_utd| resolved_utd.event_id.clone()).collect();

        let mut maybe_resolved_events = Vec::with_capacity(resolved_utds.len());
        let mut verification_candidates: BTreeMap<_, _> = if admit_verification {
            resolved_utds
                .iter()
                .filter_map(|resolved| {
                    let kind = late_verification_event(&resolved.decrypted_event.event)?;
                    Some((resolved.event_id.clone(), kind))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        // Changed for Dirac: what the sync applied is held before the
        // room's caches, as every other reader does: a sync response holds
        // it while it opens the cache of a room it meets first, which waits
        // for every reader of the caches. Held until the verification
        // events are admitted, in the room cache and the event-focused ones.
        let client = self.client().ok();
        let applied = if !verification_candidates.is_empty()
            && let Some(client) = &client
        {
            Some(client.hold_applied_sync().await)
        } else {
            None
        };
        let all_caches = self.all_caches_for_room(room_id).await?;

        // # Room cache, thread caches, and pinned-event cache
        //
        // For each resolved UTD, find the corresponding event (either in-store
        // or in-memory of the room cache), build the resolved event, and
        // replace it in the store. We use the room cache for that because it
        // contains all events (there is an exception with the event-focused
        // cache, see below).
        //
        // # Event-focused cache
        //
        // Events received by the sync or pagination are not forwarded to the
        // event-focused cache: it handles its own set of events. All of them
        // live in-memory, there are not put in the store by any cache. So this
        // cache will miss all UTD resolutions. To address that, the
        // event-focused cache resolves UTD on its own, without the general
        // logic described above.
        {
            let room_cache = &all_caches.room;
            let mut state = room_cache.state().write().await?;

            let mut maybe_resolved_in_memory_events = Vec::new();
            let mut opened_in_store = false;
            let mut verification_events = Vec::new();

            for resolved_utd in resolved_utds {
                // Try to locate the event (either in-store or in-memory).
                if let Some((location, event)) = state.find_event(&resolved_utd.event_id).await? {
                    let verification = verification_candidates.remove(&resolved_utd.event_id);
                    let was_encrypted =
                        matches!(event.kind, TimelineEventKind::UnableToDecrypt { .. });
                    let maybe_resolved_event =
                        MaybeResolvedEvent::NotYet(resolved_utd).try_resolve_event(event);

                    if was_encrypted
                        && let Some(resolved) = maybe_resolved_event.as_resolved()
                        && let Some(kind) = verification
                    {
                        if !applied.as_ref().is_some_and(|applied| applied.state.settled())
                            || state.would_overwrite_redaction(resolved).await?
                        {
                            continue;
                        }
                        verification_events.push((kind, resolved.encryption_info().cloned()));
                    }
                    // It is an in-memory event, let's keep it apart to replace
                    // in-memory UTDs.
                    if matches!(location, EventLocation::Memory(_)) {
                        maybe_resolved_in_memory_events.push(maybe_resolved_event.clone());
                    } else {
                        opened_in_store |=
                            was_encrypted && maybe_resolved_event.as_resolved().is_some();
                    }

                    // Even is known, let's keep it for later, even if
                    // unresolved.
                    maybe_resolved_events.push(maybe_resolved_event);
                } else {
                    // Event is unknown by the room cache, the thread caches,
                    // nor the pinned-events cache. However, it might be known
                    // by an event-focused cache! So let's keep it for later.
                    maybe_resolved_events.push(MaybeResolvedEvent::NotYet(resolved_utd));
                }
            }

            // Replace all resolved events in the store.
            state
                .save_events(
                    maybe_resolved_events
                        .iter()
                        .filter_map(|resolved_event| resolved_event.as_resolved())
                        .cloned(),
                )
                .await?;

            // Admit verification only after the cache accepted the
            // decryption. Keep the write lock through admission so a sync
            // redaction cannot intervene.
            if !verification_events.is_empty()
                && let Some(client) = &client
            {
                verification_events.sort_by_key(|(event, _)| {
                    (!is_verification_request(event), event.origin_server_ts())
                });
                for (event, encryption_info) in verification_events {
                    if let Err(error) = client
                        .encryption()
                        .receive_late_verification_event(&event, encryption_info.as_deref(), false)
                        .await
                    {
                        warn!(?error, "Failed to take in a verification event decrypted late");
                    }
                }
            }

            // Saving events doesn't notify the linked chunk update observers,
            // so index the resolved events explicitly.
            #[cfg(feature = "experimental-search")]
            self.linked_chunk_update_sender.send_to_search_index(
                room_id.to_owned(),
                maybe_resolved_events
                    .iter()
                    .filter_map(|resolved_event| resolved_event.as_resolved())
                    .cloned()
                    .collect(),
            );

            // Now, replace the in-memory events.
            let timeline_event_diffs = state
                .replace_in_memory_utds(&maybe_resolved_in_memory_events)
                .await?
                .unwrap_or_default();

            if !timeline_event_diffs.is_empty() {
                state.update_sender.send(
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                        diffs: timeline_event_diffs,
                        origin: EventsOrigin::Cache,
                    }),
                    Some(RoomEventCacheGenericUpdate { room_id: room_id.to_owned() }),
                );
            } else if opened_in_store {
                // Changed for Dirac: messages that are only in the store can
                // be read now. No view of the room shows them, but whoever
                // counts them has to know.
                let _ = self
                    .generic_update_sender
                    .send(RoomEventCacheGenericUpdate { room_id: room_id.to_owned() });
            }
        }

        // Resolve in-memory UTDs on the thread caches.
        {
            // TODO: This ain't great for performance; there shouldn't be that
            // many thread caches alive at the same time, but they could
            // accumulate over time. Consider keeping track of which linked
            // chunk contains which event ID, to avoid doing the linear searches
            // here.

            // Replaces UTDs in each thread, and maybe update the thread
            // summary.
            for (thread_id, thread_cache) in try_join_all(
                all_caches.threads.read().await.iter().map(|(thread_id, thread_cache)| async {
                    Result::<_, EventCacheError>::Ok(
                        // If at least one event has been replaced, return the
                        // `thread_id` and the `thread_cache` to update the
                        // thread summary later.
                        thread_cache
                            .replace_in_memory_utds(&maybe_resolved_events)
                            .await?
                            .then(|| (thread_id.clone(), thread_cache.clone())),
                    )
                }),
            )
            .await?
            .into_iter()
            // Filter out results that are `None`, i.e. a thread where no UTD has been replaced.
            .flatten()
            {
                let new_thread_summary =
                    thread_cache.update_thread_summary(SummaryChange::default()).await?;

                all_caches.room.update_thread_summary(&thread_id, new_thread_summary)?;
            }
        }

        // Resolve in-memory UTDs on the pinned-events cache.
        if let Some(pinned_events_cache) = all_caches.pinned_events.get() {
            pinned_events_cache.replace_in_memory_utds(&maybe_resolved_events).await?;
        }

        // Resolve in-memory UTDs on the event-focused caches.
        {
            // TODO: This ain't great for performance; there shouldn't be that
            // many event-focused caches alive at the same time, but they could
            // accumulate over time. Consider keeping track of which linked
            // chunk contains which event ID, to avoid doing the linear searches
            // here.
            let focused = all_caches.event_focused.read().await;
            let mut verifications = Vec::new();
            for cache in focused.values() {
                for id in cache.replace_in_memory_utds(&maybe_resolved_events).await? {
                    if let Some(event) = verification_candidates.remove(&id) {
                        verifications.push((cache, id, event));
                    }
                }
            }
            if applied.as_ref().is_some_and(|applied| applied.state.settled()) {
                verifications.sort_by_key(|(_, _, event)| {
                    (!is_verification_request(event), event.origin_server_ts())
                });
                for (cache, id, _) in verifications {
                    cache.admit_late_verification(&id).await?;
                }
            }
        }

        let report =
            RedecryptorReport::ResolvedUtds { room_id: room_id.to_owned(), events: event_ids };
        let _ = self.redecryption_channels.utd_reporter.send(report);

        Ok(())
    }

    /// Attempt to decrypt a single event.
    async fn decrypt_event(
        &self,
        room_id: &RoomId,
        room: Option<&Room>,
        push_context: Option<&PushContext>,
        event: &Raw<EncryptedEvent>,
    ) -> Option<(DecryptedRoomEvent, Option<Vec<Action>>)> {
        #[cfg(test)]
        if let Ok(Some(event_id)) = event.get_field::<OwnedEventId>("event_id") {
            *DECRYPTION_ATTEMPTS.lock().unwrap().entry(event_id).or_default() += 1;
        }
        if let Some(room) = room {
            match room
                .decrypt_event(
                    event.cast_ref_unchecked::<OriginalSyncRoomEncryptedEvent>(),
                    push_context,
                )
                .await
            {
                Ok(maybe_decrypted) => {
                    let actions = maybe_decrypted.push_actions().map(|a| a.to_vec());

                    if let TimelineEventKind::Decrypted(decrypted) = maybe_decrypted.kind {
                        Some((decrypted, actions))
                    } else {
                        warn!(
                            "Failed to redecrypt an event despite receiving a room key or request to redecrypt"
                        );
                        None
                    }
                }
                Err(e) => {
                    warn!(
                        "Failed to redecrypt an event despite receiving a room key or request to redecrypt {e:?}"
                    );
                    None
                }
            }
        } else {
            let client = self.client().ok()?;
            let machine = client.olm_machine().await;
            let machine = machine.as_ref()?;

            match machine.decrypt_room_event(event, room_id, client.decryption_settings()).await {
                Ok(decrypted) => Some((decrypted, None)),
                Err(e) => {
                    warn!(
                        "Failed to redecrypt an event despite receiving a room key or a request to redecrypt {e:?}"
                    );
                    None
                }
            }
        }
    }

    /// Attempt to redecrypt events after room keys with the given session IDs
    /// have been received.
    ///
    /// Changed for Dirac: all the sessions of one room at once, with one
    /// read of the room's events.
    #[instrument(skip_all, fields(room_id, sessions = session_ids.len()))]
    async fn retry_decryption(
        &self,
        room_id: &RoomId,
        session_ids: &BTreeSet<OwnedSessionId>,
    ) -> Result<(), EventCacheError> {
        if session_ids.is_empty() {
            return Ok(());
        }

        // Get all the relevant UTDs.
        let events = self.all_encrypted_events(room_id, session_ids).await?;
        self.retry_decryption_for_events(room_id, events).await
    }

    /// Attempt to redecrypt events that were persisted in the event cache.
    #[instrument(skip_all, fields(updates.linked_chunk_id))]
    async fn retry_decryption_for_event_cache_updates(
        &self,
        updates: RoomEventCacheLinkedChunkUpdate,
    ) -> Result<(), EventCacheError> {
        let room_id = updates.linked_chunk_id.room_id();
        let events: Vec<_> = updates
            .updates
            .into_iter()
            .flat_map(|updates| updates.into_items())
            .filter_map(filter_timeline_event_to_utd)
            .collect();

        self.retry_decryption_for_events(room_id, events).await
    }

    async fn retry_decryption_for_in_memory_events(&self) {
        let utds = self.all_in_memory_encrypted_events().await;

        for (room_id, utds) in utds.into_iter() {
            if let Err(e) = self.retry_decryption_for_events(&room_id, utds).await {
                warn!(%room_id, "Failed to redecrypt in-memory events {e:?}");
            }
        }
    }

    /// Changed for Dirac: the events of `events` worth an attempt to decrypt
    /// them: each event once, though it is held both in the store and in an
    /// event-focused cache, and only the events the stored key of their
    /// session reaches. A key that came from the backup or a forward can
    /// start later than an event; trying the event would fail. Such an event
    /// still asks the backup for its key, as a failed attempt does.
    async fn events_worth_decrypting(
        &self,
        room_id: &RoomId,
        room: Option<&Room>,
        events: Vec<EventIdAndUtd>,
    ) -> Vec<EventIdAndUtd> {
        let mut seen = BTreeSet::new();
        let events: Vec<_> =
            events.into_iter().filter(|(event_id, _)| seen.insert(event_id.clone())).collect();

        let Ok(client) = self.client() else {
            return events;
        };
        let mut first_known: BTreeMap<OwnedSessionId, Option<Option<u32>>> = BTreeMap::new();
        {
            let machine = client.olm_machine().await;
            let Some(machine) = machine.as_ref() else {
                return events;
            };
            for (_, event) in &events {
                if let Some((session_id, _)) = megolm_position(event)
                    && !first_known.contains_key(&session_id)
                {
                    // A failed read is not taken as a missing key.
                    let known = machine
                        .store()
                        .get_inbound_group_session(room_id, &session_id)
                        .await
                        .ok()
                        .map(|session| session.map(|session| session.first_known_index()));
                    first_known.insert(session_id, known);
                }
            }
        }

        let mut worth = Vec::with_capacity(events.len());
        for (event_id, event) in events {
            let reached = match megolm_position(&event) {
                Some((session_id, index)) => match first_known.get(&session_id) {
                    Some(Some(known)) => known.is_some_and(|first| first <= index),
                    _ => true,
                },
                None => true,
            };
            if reached {
                worth.push((event_id, event));
            } else if room.is_some() {
                client.encryption().backups().maybe_download_room_key(
                    room_id.to_owned(),
                    event.cast_unchecked::<OriginalSyncRoomEncryptedEvent>(),
                );
            }
        }
        worth
    }

    /// Attempt to redecrypt a chunk of UTDs.
    #[instrument(skip_all, fields(room_id, session_id))]
    async fn retry_decryption_for_events(
        &self,
        room_id: &RoomId,
        events: Vec<EventIdAndUtd>,
    ) -> Result<(), EventCacheError> {
        trace!("Retrying to decrypt");

        if events.is_empty() {
            trace!("No relevant events found.");
            return Ok(());
        }

        let room = self.client().ok().and_then(|client| client.get_room(room_id));
        let events = self.events_worth_decrypting(room_id, room.as_ref(), events).await;
        if events.is_empty() {
            return Ok(());
        }
        let push_context =
            if let Some(room) = &room { room.push_context().await.ok().flatten() } else { None };

        // Let's attempt to decrypt them them.
        let mut decrypted_events = Vec::with_capacity(events.len());

        for (event_id, event) in events {
            // If we managed to decrypt the event, and we should have to since
            // we received the room key for this specific event, then replace
            // the event.
            if let Some((decrypted_event, actions)) = self
                .decrypt_event(
                    room_id,
                    room.as_ref(),
                    push_context.as_ref(),
                    event.cast_ref_unchecked(),
                )
                .await
            {
                decrypted_events.push(ResolvedUtd { event_id, decrypted_event, actions });
            }
        }

        if !decrypted_events.is_empty() && tracing::level_enabled!(tracing::Level::TRACE) {
            let event_ids: BTreeSet<_> =
                decrypted_events.iter().map(|resolved_utd| &resolved_utd.event_id).collect();

            trace!(?event_ids, "Successfully redecrypted events");
        }

        // Replace the events and notify listeners that UTDs have been replaced
        // with decrypted events.
        self.on_resolved_utds(room_id, decrypted_events, true).await?;

        Ok(())
    }

    /// Attempt to update the encryption info for the given list of events.
    async fn update_encryption_info_for_events(
        &self,
        room: &Room,
        events: Vec<EventIdAndEvent>,
    ) -> Result<(), EventCacheError> {
        // Let's attempt to update their encryption info.
        let mut updated_events = Vec::with_capacity(events.len());

        for (event_id, mut event) in events {
            if let Some(session_id) = event.encryption_info.session_id() {
                let new_encryption_info =
                    room.get_encryption_info(session_id, &event.encryption_info.sender).await;

                // Only create a replacement if the encryption info actually
                // changed.
                if let Some(new_encryption_info) = new_encryption_info
                    && event.encryption_info != new_encryption_info
                {
                    // Changed for Dirac: the session in the store vouches
                    // only for text its own ratchet decrypted. A direct key
                    // can replace an imported ratchet it does not connect to
                    // under the same session ID; what the replaced ratchet
                    // decrypted must not take the trust of the new one.
                    let old_ratchet = event.encryption_info.ratchet_id();
                    let new_ratchet = new_encryption_info.ratchet_id();
                    if old_ratchet == new_ratchet {
                        event.encryption_info = new_encryption_info;
                    } else if new_ratchet.is_some() {
                        // Another ratchet holds the session now. Only a fresh
                        // decryption of the ciphertext could attach it to
                        // this text.
                        let untrusted = VerificationState::Unverified(VerificationLevel::None(
                            DeviceLinkProblem::InsecureSource,
                        ));
                        if event.encryption_info.verification_state == untrusted {
                            continue;
                        }
                        Arc::make_mut(&mut event.encryption_info).verification_state = untrusted;
                    } else {
                        // The stored session carries no identity (written by
                        // a build without them): nothing to compare with.
                        continue;
                    }
                    updated_events.push(ResolvedUtd {
                        event_id,
                        decrypted_event: event,
                        actions: None,
                    });
                }
            }
        }

        if !updated_events.is_empty() && tracing::level_enabled!(tracing::Level::TRACE) {
            let event_ids: BTreeSet<_> =
                updated_events.iter().map(|resolved_utd| &resolved_utd.event_id).collect();

            trace!(?event_ids, "Replacing the encryption info of some events");
        }

        self.on_resolved_utds(room.room_id(), updated_events, false).await
    }

    /// Changed for Dirac: all the sessions of one room at once, with one
    /// read of the room's events.
    #[instrument(skip_all, fields(room_id, sessions = session_ids.len()))]
    async fn update_encryption_info(
        &self,
        room_id: &RoomId,
        session_ids: &BTreeSet<OwnedSessionId>,
    ) -> Result<(), EventCacheError> {
        if session_ids.is_empty() {
            return Ok(());
        }

        trace!("Updating encryption info");

        let Ok(client) = self.client() else {
            return Ok(());
        };

        let Some(room) = client.get_room(room_id) else {
            return Ok(());
        };

        // Get all the relevant events.
        let events = self.all_decrypted_events(room_id, session_ids).await?;

        if events.is_empty() {
            trace!("No relevant events found.");
            return Ok(());
        }

        // Let's attempt to update their encryption info.
        self.update_encryption_info_for_events(&room, events).await
    }

    async fn retry_update_encryption_info_for_in_memory_events(&self) {
        let decrypted_events = self.all_in_memory_decrypted_events().await;

        for (room_id, events) in decrypted_events.into_iter() {
            let Some(room) = self.client().ok().and_then(|c| c.get_room(&room_id)) else {
                continue;
            };

            if let Err(e) = self.update_encryption_info_for_events(&room, events).await {
                warn!(
                    %room_id,
                    "Failed to replace the encryption info for in-memory events {e:?}"
                );
            }
        }
    }

    /// Retry to decrypt and update the encryption info of all the events
    /// contained in the memory part of the event cache.
    ///
    /// This list of events will map one-to-one to the events components
    /// subscribed to the event cache are have received and are keeping cached.
    ///
    /// If components subscribed to the event cache are doing additional
    /// caching, they'll need to listen to [`RedecryptorReport`]s and explicitly
    /// request redecryption attempts using [`EventCache::request_decryption`].
    async fn retry_in_memory_events(&self) {
        self.retry_decryption_for_in_memory_events().await;
        self.retry_update_encryption_info_for_in_memory_events().await;
    }

    /// Changed for Dirac: handles an explicit request, such as the one of a
    /// timeline that was just built, with one read of the room's events for
    /// the undecryptable ones and one for the others.
    async fn handle_decryption_request(&self, request: DecryptionRetryRequest) {
        trace!(?request, "Received a redecryption request");

        let _ =
            self.retry_decryption(&request.room_id, &request.utd_session_ids).await.inspect_err(
                |e| warn!("Error redecrypting after an explicit request was received {e:?}"),
            );

        let _ = self
            .update_encryption_info(&request.room_id, &request.refresh_info_session_ids)
            .await
            .inspect_err(
                |e| warn!(room_id = %request.room_id, "Unable to update the encryption info {e:?}"),
            );
    }
}

/// Changed for Dirac: the Megolm session of an encrypted event and the index
/// of its message in it.
fn megolm_position(event: &Raw<AnySyncTimelineEvent>) -> Option<(OwnedSessionId, u32)> {
    use matrix_sdk_base::crypto::types::events::room::encrypted::{
        EncryptedEvent, RoomEventEncryptionScheme,
    };
    let event = event.cast_ref_unchecked::<EncryptedEvent>().deserialize().ok()?;
    let RoomEventEncryptionScheme::MegolmV1AesSha2(content) = event.content.scheme else {
        return None;
    };
    Some((content.session_id, content.ciphertext.message_index()))
}

/// Changed for Dirac: how often each event was given to the crypto machine
/// to decrypt again, for the tests.
#[cfg(test)]
pub(super) static DECRYPTION_ATTEMPTS: std::sync::LazyLock<
    std::sync::Mutex<BTreeMap<OwnedEventId, usize>>,
> = std::sync::LazyLock::new(Default::default);

/// Changed for Dirac: how many explicit requests, as a timeline just built
/// makes, are served between two rooms of a batch of received keys: enough
/// that a room the user opens does not wait for the batch, few enough that
/// many requests do not hold the batch back in turn.
const REQUESTS_BETWEEN_ROOMS: usize = 2;

/// Changed for Dirac: serves at most [`REQUESTS_BETWEEN_ROOMS`] of the
/// explicit requests waiting, if any, without waiting for one.
async fn serve_waiting_requests(
    cache: &EventCacheInner,
    requests: &mut std::pin::Pin<&mut UnboundedReceiverStream<DecryptionRetryRequest>>,
) {
    for _ in 0..REQUESTS_BETWEEN_ROOMS {
        match requests.as_mut().next().now_or_never() {
            Some(Some(request)) => cache.handle_decryption_request(request).await,
            _ => break,
        }
    }
}

/// Changed for Dirac: the sessions of `keys` grouped by room, the rooms in
/// the order in which their first key came.
fn sessions_by_room<'a>(
    keys: impl Iterator<Item = (&'a RoomId, SessionId<'a>)>,
) -> Vec<(OwnedRoomId, BTreeSet<OwnedSessionId>)> {
    let mut rooms: Vec<(OwnedRoomId, BTreeSet<OwnedSessionId>)> = Vec::new();
    let mut index: BTreeMap<&RoomId, usize> = BTreeMap::new();

    for (room_id, session_id) in keys {
        let at = *index.entry(room_id).or_insert_with(|| {
            rooms.push((room_id.to_owned(), BTreeSet::new()));
            rooms.len() - 1
        });
        rooms[at].1.insert(session_id.to_owned());
    }

    rooms
}

impl EventCache {
    /// Changed for Dirac: try every undecryptable event held in memory
    /// again, in the background. Each one that still cannot be read asks the
    /// key backup for its key, which lets the backup lookups find again what
    /// they had to turn away while they were full.
    pub(crate) fn retry_undecryptable_in_memory(&self) {
        self.inner.redecryption_channels.rescan.notify_one();
    }

    /// Explicitly request the redecryption of a set of events.
    ///
    /// The redecryption logic in the event cache might sometimes miss that a
    /// room key has become available and that a certain set of events has
    /// become decryptable.
    ///
    /// This might happen because some room keys might arrive in a separate
    /// process handling push notifications or if a room key arrives but the
    /// process shuts down before we could have decrypted the events.
    ///
    /// For this reason it is useful to tell the event cache explicitly that
    /// some events should be retried to be redecrypted.
    ///
    /// This method allows you to do so. The events that get decrypted, if any,
    /// will be advertised over the usual event cache subscription mechanism
    /// which can be accessed using the [`RoomEventCache::subscribe()`] method.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, event_cache::DecryptionRetryRequest};
    /// # use url::Url;
    /// # use ruma::owned_room_id;
    /// # use std::collections::BTreeSet;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let client = Client::new(homeserver).await?;
    /// let event_cache = client.event_cache().unwrap();
    /// let room_id = owned_room_id!("!my_room:localhost");
    ///
    /// let request = DecryptionRetryRequest {
    ///     room_id,
    ///     utd_session_ids: BTreeSet::from(["session_id".into()]),
    ///     refresh_info_session_ids: BTreeSet::new(),
    /// };
    ///
    /// event_cache.request_decryption(request);
    /// # anyhow::Ok(()) };
    /// ```
    pub fn request_decryption(&self, request: DecryptionRetryRequest) {
        let _ =
            self.inner.redecryption_channels.decryption_request_sender.send(request).inspect_err(
                |_| warn!("Requesting a decryption while the redecryption task has been shut down"),
            );
    }

    /// Subscribe to reports that the redecryptor generates.
    ///
    /// The redecryption logic in the event cache might sometimes miss that a
    /// room key has become available and that a certain set of events has
    /// become decryptable.
    ///
    /// This might happen because some room keys might arrive in a separate
    /// process handling push notifications or if room keys arrive faster than
    /// we can handle them.
    ///
    /// This stream can be used to get notified about such situations as well as
    /// a general channel where the event cache reports which events got
    /// successfully redecrypted.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, event_cache::RedecryptorReport};
    /// # use url::Url;
    /// # use tokio_stream::StreamExt;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let client = Client::new(homeserver).await?;
    /// let event_cache = client.event_cache().unwrap();
    ///
    /// let mut stream = event_cache.subscribe_to_decryption_reports();
    ///
    /// while let Some(Ok(report)) = stream.next().await {
    ///     match report {
    ///         RedecryptorReport::Lagging => {
    ///             // The event cache might have missed to redecrypt some events. We should tell
    ///             // it which events we care about, i.e. which events we're displaying to the
    ///             // user, and let it redecrypt things with an explicit request.
    ///         }
    ///         RedecryptorReport::BackupAvailable => {
    ///             // A backup has become available. We can, just like in the Lagging case, tell
    ///             // the event cache to attempt to redecrypt some events.
    ///             //
    ///             // This is only necessary with the BackupDownloadStrategy::OnDecryptionFailure
    ///             // as the decryption attempt in this case will trigger the download of the
    ///             // room key from the backup.
    ///         }
    ///         RedecryptorReport::ResolvedUtds { .. } => {
    ///             // This may be interesting for statistical reasons or in case we'd like to
    ///             // fetch and inspect these events in some manner.
    ///         }
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub fn subscribe_to_decryption_reports(
        &self,
    ) -> impl Stream<Item = Result<RedecryptorReport, BroadcastStreamRecvError>> + use<> {
        BroadcastStream::new(self.inner.redecryption_channels.utd_reporter.subscribe())
    }
}

/// Struct holding the state of the room key collation task. Holds keys
/// received from the [`OlmMachine`] in arrival order, *without* deduplication.
/// These are passed to the main task for redecryption whenever it is available
/// to do work.
#[derive(Default)]
struct RoomKeyCollator {
    /// A list of sessions we received room keys for in arrival order.
    room_keys: VecDeque<RoomKeyInfo>,
    /// A list of sessions for which we received withheld info in arrival order.
    withheld: VecDeque<RoomKeyWithheldInfo>,
    /// A flag denoting if the room key stream lagged.
    pub lagged: bool,
}

impl RoomKeyCollator {
    /// The default maximum size of the lists of stored room keys and withheld
    /// keys. If we are asked to add more than this number of either, we
    /// throw away the oldest to make room.
    #[cfg(not(test))]
    const CAPACITY: usize = 10_000;
    /// Use a reduced capacity for tests to reduce running times.
    #[cfg(test)]
    const CAPACITY: usize = 100;

    /// An iterator over all collated room keys in arrival order.
    pub fn room_keys_iter(&self) -> impl Iterator<Item = &RoomKeyInfo> {
        self.room_keys.iter()
    }

    /// Append `key` to the collator state so the main task can process it
    /// later without giving the OlmMachine's room key withheld info stream to
    /// exceed its internal capacity.
    pub fn add_key(&mut self, key: RoomKeyInfo) {
        // If we are about to exceed the capacity, pop the front of the queue.
        if self.room_keys.len() == Self::CAPACITY {
            self.room_keys.pop_front();
            self.lagged = true;
        }
        self.room_keys.push_back(key);
    }

    /// An iterator over all collated withheld info in arrival order.
    pub fn withheld_iter(&self) -> impl Iterator<Item = &RoomKeyWithheldInfo> {
        self.withheld.iter()
    }

    /// Append `info` to the collator state so the main task can process it
    /// later without giving the OlmMachine's room key withheld info stream to
    /// exceed its internal capacity.
    pub fn add_withheld(&mut self, info: RoomKeyWithheldInfo) {
        // If we are about to exceed the capacity, pop the front of the queue.
        if self.withheld.len() == Self::CAPACITY {
            self.withheld.pop_front();
            // TODO: is it necessary to trigger re-decryption if we can't
            // process withheld info?
            self.lagged = true;
        }
        self.withheld.push_back(info);
    }
}

async fn send_report_and_retry_memory_events(
    cache: &Weak<EventCacheInner>,
    report: RedecryptorReport,
) -> Result<(), ()> {
    let Some(cache) = cache.upgrade() else {
        return Err(());
    };

    cache.retry_in_memory_events().await;
    let _ = cache.redecryption_channels.utd_reporter.send(report);

    Ok(())
}

/// Struct holding on to the redecryption task.
///
/// This struct implements the bulk of the redecryption task. It listens to the
/// various streams that should trigger redecryption attempts.
///
/// For more info see the [module level docs](self).
pub(crate) struct Redecryptor {
    main_task: BackgroundTaskHandle,
    collator_task: BackgroundTaskHandle,
}

impl Redecryptor {
    /// Stop the redecryption tasks for good.
    pub(super) fn abort(&self) {
        self.main_task.abort();
        self.collator_task.abort();
    }

    /// Create a new [`Redecryptor`].
    ///
    /// This creates a task that listens to various streams and attempts to
    /// redecrypt UTDs that can be found inside the [`EventCache`].
    pub(super) fn new(
        client: &Client,
        cache: Weak<EventCacheInner>,
        receiver: UnboundedReceiver<DecryptionRetryRequest>,
        linked_chunk_update_sender: &LinkedChunkUpdateSender,
    ) -> Self {
        let linked_chunk_stream = BroadcastStream::new(linked_chunk_update_sender.subscribe());
        let backup_state_stream = client.encryption().backups().state_stream();

        // Process the room key stream in a separate task so we collect them
        // even if the main task is slow. There are two tasks involved:
        //
        // - The collator task, which pushes room keys and withheld info
        //   received from the OlmMachine into a queue, and notifies the main
        //   task when this occurs; and
        // - The main redecryption task, which pulls from both queues when it is
        //   able to do work.
        //
        // The collator state is shared between the collator and redecryptor
        // tasks, so needs to be behind a shared Mutex.
        let collator = Arc::new(Mutex::new(RoomKeyCollator::default()));
        let collator_notify = Arc::new(Notify::new());
        let rescan = cache.upgrade().map_or_else(
            || Arc::new(Notify::new()),
            |cache| cache.redecryption_channels.rescan.clone(),
        );
        let collator_task = client
            .task_monitor()
            .spawn_infinite_task(
                "event_cache::redecryptor::collator",
                Self::room_key_collator_task(
                    cache.clone(),
                    collator.clone(),
                    collator_notify.clone(),
                ),
            )
            .abort_on_drop();

        let main_task = client
            .task_monitor()
            .spawn_infinite_task("event_cache::redecryptor", async {
                let request_redecryption_stream = UnboundedReceiverStream::new(receiver);

                Self::main_redecryptor_task(
                    cache,
                    request_redecryption_stream,
                    linked_chunk_stream,
                    backup_state_stream,
                    collator,
                    collator_notify,
                    rescan,
                )
                .await;
            })
            .abort_on_drop();

        Self { main_task, collator_task }
    }

    /// (Re)-subscribe to the room key stream from the [`OlmMachine`].
    ///
    /// This needs to happen any time this stream returns a `None` meaning that
    /// the sending part of the stream has been dropped.
    async fn subscribe_to_room_key_stream(
        cache: &Weak<EventCacheInner>,
    ) -> Option<(
        impl Stream<Item = Result<Vec<RoomKeyInfo>, BroadcastStreamRecvError>>,
        impl Stream<Item = Vec<RoomKeyWithheldInfo>>,
    )> {
        let event_cache = cache.upgrade()?;
        let client = event_cache.client().ok()?;
        let machine = client.olm_machine().await;

        if machine.is_none() {
            warn!("No encryption session found. Did you subscribe to the event cache too early?");
        }

        machine.as_ref().map(|m| {
            (m.store().room_keys_received_stream(), m.store().room_keys_withheld_received_stream())
        })
    }

    async fn main_redecryptor_task(
        cache: Weak<EventCacheInner>,
        decryption_request_stream: UnboundedReceiverStream<DecryptionRetryRequest>,
        events_stream: BroadcastStream<RoomEventCacheLinkedChunkUpdate>,
        backup_state_stream: impl Stream<Item = Result<BackupState, BroadcastStreamRecvError>>,
        collator: Arc<Mutex<RoomKeyCollator>>,
        collator_notify: Arc<Notify>,
        rescan: Arc<Notify>,
    ) {
        // We pin the decryption request stream here we don't want to miss
        // messages coming from the stream while recreating it unnecessarily.
        let mut decryption_request_stream = pin!(decryption_request_stream);
        let mut events_stream = pin!(events_stream);
        let mut backup_state_stream = pin!(backup_state_stream);

        loop {
            tokio::select! {
                // An explicit request, presumably from the timeline, has been
                // received to decrypt events that were encrypted with a certain
                // room key.
                Some(request) = decryption_request_stream.next() => {
                        let Some(cache) = cache.upgrade() else {
                            // The event cache has gone away - we assume this
                            // is during shutdown, so we should tear
                            // ourselves down too.
                            break;
                        };

                        cache.handle_decryption_request(request).await;
                }

                // The room key collation task has notified us we have room
                // keys to process.
                _ = collator_notify.notified() => {
                    // Lock the collator mutex and take ownership of its
                    // contents, replacing it with an empty one. This
                    // allows us to work through all the keys that have been
                    // collected while the collator task can resume with a
                    // fresh collector without us blocking it.
                    let collator = mem::take(&mut *collator.lock());

                    if collator.lagged {
                        // We missed some room keys, we need to report this in
                        // case a listener has and idea which UTDs we should
                        // attempt to redecrypt.
                        //
                        // This would most likely be the timeline from the UI
                        // crate. The timeline might attempt to redecrypt all
                        // UTDs it is showing to the user.
                        warn!("The room key stream lagged, reporting the lag to our listeners");
                        if send_report_and_retry_memory_events(&cache, RedecryptorReport::Lagging).await.is_err() {
                            // Sending the report failed - something is bad
                            // so bail out entirely.
                            break;
                        }
                    }

                    // Alright, some room keys were received and persisted in
                    // our store, let's attempt to redecrypt events that were
                    // encrypted using these room keys.
                    let Some(cache) = cache.upgrade() else {
                        // Event cache is gone -  presume we are in shutdown.
                        break;
                    };

                    // Changed for Dirac: the keys are taken room by room, all
                    // the sessions of a room with one read of its events. A
                    // restored backup brings thousands of keys for the rooms
                    // of the account: one read per key kept this task busy
                    // for minutes, and the rooms opened meanwhile, whose own
                    // requests waited behind it, stayed unreadable.
                    if !collator.room_keys.is_empty() {
                        trace!(keys = collator.room_keys.len(), "Received new room keys");

                        let rooms = sessions_by_room(
                            collator.room_keys_iter().map(|key| (&*key.room_id, key.session_id.as_str())),
                        );

                        for (room_id, session_ids) in &rooms {
                            // A room the user opens meanwhile asks for its
                            // own events: it does not wait for the others.
                            serve_waiting_requests(&cache, &mut decryption_request_stream).await;

                            let _ = cache
                                .retry_decryption(room_id, session_ids)
                                .await
                                .inspect_err(|e| warn!(%room_id, "Error redecrypting {e:?}"));
                        }

                        for (room_id, session_ids) in &rooms {
                            serve_waiting_requests(&cache, &mut decryption_request_stream).await;
                            let _ = cache.update_encryption_info(room_id, session_ids).await.inspect_err(|e|
                                warn!(
                                    %room_id,
                                    "Unable to update the encryption info {e:?}",
                                ));
                        }
                    }

                    if !collator.withheld.is_empty() {
                        trace!(withheld = collator.withheld.len(), "Received new withheld infos");

                        let rooms = sessions_by_room(collator.withheld_iter().map(
                            |RoomKeyWithheldInfo { room_id, session_id, .. }| (&**room_id, session_id.as_str()),
                        ));

                        for (room_id, session_ids) in &rooms {
                            serve_waiting_requests(&cache, &mut decryption_request_stream).await;
                            let _ = cache.update_encryption_info(room_id, session_ids).await.inspect_err(|e|
                                warn!(
                                    %room_id,
                                    "Unable to update the encryption info {e:?}",
                                ));
                        }
                    }
                },
                // Events that the event cache handled. If the event cache
                // received any UTDs, let's attempt to redecrypt them in case
                // the room key was received before the event cache was able to
                // return them using `get_utds()`.
                Some(event_updates) = events_stream.next() => {
                    match event_updates {
                        Ok(updates) => {
                            let Some(cache) = cache.upgrade() else {
                                break;
                            };

                            let linked_chunk_id = updates.linked_chunk_id.to_owned();

                            let _ = cache.retry_decryption_for_event_cache_updates(updates).await.inspect_err(|e|
                                warn!(
                                    %linked_chunk_id,
                                    "Unable to handle UTDs from event cache updates {e:?}",
                                )
                            );
                        }
                        Err(_) => {
                            if send_report_and_retry_memory_events(&cache, RedecryptorReport::Lagging).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                // Changed for Dirac: see
                // `EventCache::retry_undecryptable_in_memory`.
                _ = rescan.notified() => {
                    let Some(cache) = cache.upgrade() else {
                        break;
                    };
                    cache.retry_decryption_for_in_memory_events().await;
                }
                Some(backup_state_update) = backup_state_stream.next() => {
                    match backup_state_update {
                        Ok(state) => {
                            match state {
                                BackupState::Unknown |
                                BackupState::Creating |
                                BackupState::Enabling |
                                BackupState::Resuming |
                                BackupState::Downloading |
                                BackupState::Disabling => {
                                    // Those states aren't particularly
                                    // interesting to components listening to
                                    // R2D2 reports.
                                }
                                BackupState::Enabled => {
                                    // Alright, the backup got enabled, we might
                                    // or might not have downloaded the room
                                    // keys from the backup. In case they get
                                    // downloaded on-demand, let's try to
                                    // decrypt all the events we have cached
                                    // in-memory.
                                    if send_report_and_retry_memory_events(&cache, RedecryptorReport::BackupAvailable).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            if send_report_and_retry_memory_events(&cache, RedecryptorReport::Lagging).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                else => break,
            }
        }

        info!("Shutting down the event cache redecryptor");
    }

    /// Listens for new room keys and withheld info broadcast by the
    /// [`OlmMachine`] and collates them into a convenient struct the main
    /// task can process when it is available to do work.
    async fn room_key_collator_task(
        cache: Weak<EventCacheInner>,
        collator: Arc<Mutex<RoomKeyCollator>>,
        notify: Arc<Notify>,
    ) {
        // The OlmMachine occasionally drops and re-sets up its streams, after
        // which our existing streams will return `None`. We loop and
        // re-subscribe when this happen.
        'resubscribe: loop {
            let Some((room_key_stream, withheld_stream)) =
                Self::subscribe_to_room_key_stream(&cache).await
            else {
                // We failed to re-subscribe, meaning the OlmMachine is gone
                // entirely - presume shutdown, so bail out.
                break;
            };

            let mut room_key_stream = pin!(room_key_stream);
            let mut withheld_stream = pin!(withheld_stream);

            loop {
                tokio::select! {
                    room_keys = room_key_stream.next() => {
                        match room_keys {
                            Some(Ok(room_keys)) => {
                                trace!(?room_keys, "Received new room keys");

                                let mut collator = collator.lock();

                                for key in room_keys {
                                    collator.add_key(key);
                                }
                            },
                            Some(Err(_)) => {
                                // The room key stream lagged, but calling `send_report_and_retry_memory_events` here
                                // would take too long and may lag the stream further. Instead, let's notify the main
                                // task that this happened.
                                warn!("The room key stream lagged, notifying the main task");
                                collator.lock().lagged = true;
                            }
                            None => {
                                // The sender was dropped - resubscribe.
                                continue 'resubscribe
                            }
                        }
                        // Regardless of whether the stream lagged or not, we should notify the main task it has work to do.
                        notify.notify_one();
                    },
                    withheld = withheld_stream.next() => match withheld {
                        Some(withheld) => {
                            trace!(?withheld, "Received new withheld info");

                            let mut collator = collator.lock();

                            for info in withheld {
                                collator.add_withheld(info);
                            }

                            // Notify the main task it has work to do.
                            notify.notify_one();
                        },
                        None => {
                            // Report that the stream got recreated so
                            // listeners know about it, at the same time retry
                            // to decrypt anything we have cached in memory.
                            collator.lock().lagged = true;
                            notify.notify_one();
                            continue 'resubscribe
                        }
                    }
                }
            }
        }
    }
}

/// Helper method used by `RoomEventCacheState` and `ThreadEventCacheState` to
/// attempt to decrypt a bundled thread event we haven't tried to decrypt yet.
pub(super) async fn try_decrypt_in_place(event: &mut TimelineEvent, room: Option<&Room>) {
    if let TimelineEventKind::UnableToDecrypt { utd_info, .. } = &event.kind
        && let Some(room) = room
        && utd_info.reason == UnableToDecryptReason::Unknown
    {
        match room
            // Cast safety: a `TimelineEventKind::UnableToDecrypt` always holds the
            // `m.room.encrypted` event, and the `Unknown` reason above narrows this
            // further to the branch that has positively checked the `type` field in
            // `TimelineEvent::from_bundled_latest_event`.
            .decrypt_event(event.raw().cast_ref_unchecked::<OriginalSyncRoomEncryptedEvent>(), None)
            .await
        {
            Ok(decrypted) => {
                *event = decrypted;
                // Dirac: what it says was redacted is kept before it is
                // stored; one not kept leaves its room withheld for the run.
                if let Err(error) = room
                    .client()
                    .base_client()
                    .redaction_targets()
                    .record_events(
                        room.room_id(),
                        &room.redaction_rules(),
                        std::slice::from_ref(event),
                    )
                    .await
                {
                    error!(%error, "could not keep the redaction targets of a decrypted event");
                }
            }
            Err(e) => warn!(
                "Failed to decrypt a bundled thread event we haven't tried to decrypt yet {e:?}"
            ),
        }
    }
}

#[cfg(not(target_family = "wasm"))]
#[cfg(test)]
mod tests {
    use std::{assert_matches, collections::BTreeSet, time::Duration};

    use eyeball_im::VectorDiff;
    use futures_util::{FutureExt, StreamExt, future::join_all};
    use matrix_sdk_base::{
        crypto::{
            store::{ROOM_KEYS_RECEIVED_CAPACITY, types::RoomKeyInfo},
            types::{EventEncryptionAlgorithm, events::room::encrypted::EncryptedToDeviceEvent},
        },
        deserialized_responses::{TimelineEventKind, UnableToDecryptReason, VerificationState},
        event_cache::store::ControlledMemoryStore,
        locks::Mutex,
        sleep::sleep,
        store::StoreConfig,
    };
    use matrix_sdk_common::{
        cross_process_lock::CrossProcessLockConfig, executor::spawn, timeout::timeout,
    };
    use matrix_sdk_test::{
        JoinedRoomBuilder, SyncResponseBuilder, async_test, event_factory::EventFactory,
    };
    use ruma::{
        EventId, OwnedEventId, RoomId, RoomVersionId, UserId, device_id, event_id,
        events::{
            AnySyncTimelineEvent, MessageLikeEventContent,
            relation::Thread,
            room::{
                encrypted::OriginalSyncRoomEncryptedEvent,
                message::{AddMentions, ReplyMetadata, ReplyWithinThread, RoomMessageEventContent},
            },
        },
        owned_event_id, owned_room_id, room_id,
        serde::Raw,
        user_id,
    };
    use serde_json::json;
    use strass::assert_let;
    use tracing::{Instrument, info};
    use vodozemac::Curve25519PublicKey;
    use wiremock::{Request, Respond, ResponseTemplate};

    use crate::{
        Client, assert_let_timeout,
        encryption::EncryptionSettings,
        event_cache::{
            DecryptionRetryRequest, RedecryptorReport, RoomEventCacheGenericUpdate,
            RoomEventCacheUpdate, TimelineVectorDiffs, caches::subscriber::Subscriber,
            redecryptor::RoomKeyCollator,
        },
        test_utils::mocks::MatrixMockServer,
    };

    async fn set_up_clients(
        room_id: &RoomId,
        alice_enables_cross_signing: bool,
        use_delayed_store: bool,
    ) -> (Client, Client, MatrixMockServer, Option<ControlledMemoryStore>) {
        let alice_span = tracing::info_span!("alice");
        let bob_span = tracing::info_span!("bob");

        let alice_user_id = user_id!("@alice:localhost");
        let alice_device_id = device_id!("ALICEDEVICE");
        let bob_user_id = user_id!("@bob:localhost");
        let bob_device_id = device_id!("BOBDEVICE");

        let matrix_mock_server = MatrixMockServer::new().await;
        matrix_mock_server.mock_crypto_endpoints_preset().await;

        let encryption_settings = EncryptionSettings {
            auto_enable_cross_signing: alice_enables_cross_signing,
            ..Default::default()
        };

        // Create some clients for Alice and Bob.

        let alice = matrix_mock_server
            .client_builder_for_crypto_end_to_end(alice_user_id, alice_device_id)
            .on_builder(|builder| {
                builder
                    .with_enable_share_history_on_invite(true)
                    .with_encryption_settings(encryption_settings)
            })
            .build()
            .instrument(alice_span.clone())
            .await;

        let encryption_settings =
            EncryptionSettings { auto_enable_cross_signing: true, ..Default::default() };

        let (store_config, store) = if use_delayed_store {
            let store = ControlledMemoryStore::new();
            store.block_writes();

            (
                StoreConfig::new(CrossProcessLockConfig::multi_process(
                    "delayed_store_event_cache_test",
                ))
                .event_cache_store(store.clone()),
                Some(store),
            )
        } else {
            (
                StoreConfig::new(CrossProcessLockConfig::multi_process(
                    "normal_store_event_cache_test",
                )),
                None,
            )
        };

        let bob = matrix_mock_server
            .client_builder_for_crypto_end_to_end(bob_user_id, bob_device_id)
            .on_builder(|builder| {
                builder
                    .with_enable_share_history_on_invite(true)
                    .with_encryption_settings(encryption_settings)
                    .store_config(store_config)
            })
            .build()
            .instrument(bob_span.clone())
            .await;

        // Ensure that Alice and Bob are aware of their devices and identities.
        matrix_mock_server.exchange_e2ee_identities(&alice, &bob).await;

        let event_factory = EventFactory::new().room(room_id).sender(alice_user_id);

        // Let us now create a room for them.
        let room_builder = JoinedRoomBuilder::new(room_id)
            .add_state_event(event_factory.create(alice_user_id, RoomVersionId::V1))
            .add_state_event(event_factory.room_encryption());

        matrix_mock_server
            .mock_sync()
            .ok_and_run(&alice, |builder| {
                builder.add_joined_room(room_builder.clone());
            })
            .instrument(alice_span)
            .await;

        matrix_mock_server
            .mock_sync()
            .ok_and_run(&bob, |builder| {
                builder.add_joined_room(room_builder);
            })
            .instrument(bob_span)
            .await;

        // Mock the members endpoint, so that Alice can share room keys with
        // Bob.
        let member_factory = EventFactory::new().room(room_id);
        matrix_mock_server
            .mock_get_members()
            .ok(vec![
                member_factory.member(alice_user_id).into_raw(),
                member_factory.member(bob_user_id).into_raw(),
            ])
            .mount()
            .await;

        (alice, bob, matrix_mock_server, store)
    }

    #[async_test]
    async fn test_room_key_collator_preserves_arrival_order() {
        let mut collator = RoomKeyCollator::default();
        let key1 = RoomKeyInfo {
            algorithm: EventEncryptionAlgorithm::MegolmV1AesSha2,
            room_id: owned_room_id!("!example:matrix.org"),
            sender_key: Curve25519PublicKey::from(b"i love coyotes! i love coyotes!!".to_owned()),
            session_id: "session1".to_owned(),
        };

        let key2 = RoomKeyInfo {
            algorithm: EventEncryptionAlgorithm::MegolmV1AesSha2,
            room_id: owned_room_id!("!example:matrix.org"),
            sender_key: Curve25519PublicKey::from(b"i really love coyotes! coyotes!!".to_owned()),
            session_id: "session2".to_owned(),
        };

        // Add the same key twice.
        collator.add_key(key1.clone());
        collator.add_key(key2);
        collator.add_key(key1);

        // We should see both copies.
        assert_eq!(collator.room_keys.len(), 3);
        assert_eq!(collator.room_keys[0].session_id, "session1");
        assert_eq!(collator.room_keys[1].session_id, "session2");
        assert_eq!(collator.room_keys[2].session_id, "session1");
    }

    #[async_test]
    async fn test_room_key_collator_evicts_oldest() {
        let key1 = RoomKeyInfo {
            algorithm: EventEncryptionAlgorithm::MegolmV1AesSha2,
            room_id: owned_room_id!("!example:matrix.org"),
            sender_key: Curve25519PublicKey::from(b"i love coyotes! i love coyotes!!".to_owned()),
            session_id: "session1".to_owned(),
        };
        let key2 = RoomKeyInfo {
            algorithm: EventEncryptionAlgorithm::MegolmV1AesSha2,
            room_id: owned_room_id!("!example:matrix.org"),
            sender_key: Curve25519PublicKey::from(b"i really love coyotes! coyotes!!".to_owned()),
            session_id: "session2".to_owned(),
        };

        // Create a collator and append `key1`.
        let mut collator = RoomKeyCollator::default();
        collator.add_key(key1);

        // Fill the collator with keys past its capacity, which should make it
        // evict `key1`.
        for _ in 0..(RoomKeyCollator::CAPACITY + 1) {
            collator.add_key(key2.clone());
        }

        // `key1` should have been evicted, and the first key should be `key2`.
        assert_eq!(collator.room_keys[0].session_id, "session2");
    }

    #[async_test]
    async fn test_redecryptor() {
        let room_id = room_id!("!test:localhost");

        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, true, false).await;

        let (event, room_key) = send_encrypted(
            &matrix_mock_server,
            &alice,
            room_id,
            event_id!("$some_id"),
            RoomMessageEventContent::text_plain("It's a secret to everybody"),
        )
        .await;

        // Let's now see what Bob's event cache does.

        let event_cache = bob.event_cache().unwrap();
        let (room_cache, _) = event_cache
            .room(room_id)
            .await
            .expect("We should be able to get to the event cache for a specific room");

        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();
        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // We regenerate the Olm machine to check if the room key stream is
        // recreated to correctly.
        bob.inner
            .base_client
            .regenerate_olm(None)
            .await
            .expect("We should be able to regenerate the Olm machine");

        // Let us forward the event to Bob.
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_event(event),
        )
        .await;

        // Alright, Bob has received an update from the cache.

        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );

        // There should be a single new event, and it should be a UTD as we did
        // not receive the room key yet.
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Append { values } = &diffs[0]);
        assert_eq!(values.len(), 1);
        assert_matches!(&values[0].kind, TimelineEventKind::UnableToDecrypt { .. });

        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);
        assert!(generic_stream.is_empty());

        // Now we send the room key to Bob.
        sync_room_keys(&matrix_mock_server, &bob, &[room_key]).await;

        // Bob should receive a new update from the cache.
        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );

        // It should replace the UTD with a decrypted event.
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Set { index, value } = &diffs[0]);
        assert_eq!(*index, 0);
        assert_matches!(&value.kind, TimelineEventKind::Decrypted { .. });

        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);
        assert!(generic_stream.is_empty());
    }

    // Changed for Dirac: a verification request that came before its room key
    // reaches the verification machine once the key arrives.
    #[async_test]
    async fn test_verification_request_decrypted_late_is_taken_in() {
        use ruma::events::{
            key::verification::VerificationMethod,
            room::message::{KeyVerificationRequestEventContent, MessageType},
        };

        let room_id = room_id!("!test:localhost");
        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, true, false).await;
        let request_id = event_id!("$request");

        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            KeyVerificationRequestEventContent::new(
                "Alice asks to verify".to_owned(),
                vec![VerificationMethod::SasV1],
                alice.device_id().unwrap().to_owned(),
                bob.user_id().unwrap().to_owned(),
            ),
        ));
        let (event, room_key) =
            send_encrypted(&matrix_mock_server, &alice, room_id, request_id, content).await;

        let event_cache = bob.event_cache().unwrap();
        let (room_cache, _) = event_cache.room(room_id).await.unwrap();
        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();

        // The request comes before its key: the sync cannot read it.
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_event(event),
        )
        .await;
        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { .. })) =
                subscriber.recv()
        );
        let alice_id = alice.user_id().unwrap();
        assert!(bob.encryption().get_verification_request(alice_id, request_id).await.is_none());

        // The key arrives, the event cache decrypts the request, and Bob can
        // answer it.
        sync_room_keys(&matrix_mock_server, &bob, &[room_key]).await;
        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { .. })) =
                subscriber.recv()
        );
        let request = bob
            .encryption()
            .get_verification_request(alice_id, request_id)
            .await
            .expect("the request decrypted late is known");
        assert!(!request.we_started());
    }

    // Changed for Dirac: a verification event decrypted late waits for what
    // the sync applied before it holds the room's caches. A sync response
    // that meets a room for the first time holds the former while it opens
    // the cache of that room, which waits for every reader of the caches:
    // the other order left both waiting for good.
    #[async_test]
    async fn test_verification_decrypted_late_never_holds_up_a_sync_opening_a_room() {
        use matrix_sdk_base::RoomState;
        use ruma::events::{
            key::verification::VerificationMethod,
            room::message::{KeyVerificationRequestEventContent, MessageType},
        };

        let room_id = room_id!("!test:localhost");
        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, true, false).await;
        let request_id = event_id!("$waiting-request");
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            KeyVerificationRequestEventContent::new(
                "Alice asks to verify".to_owned(),
                vec![VerificationMethod::SasV1],
                alice.device_id().unwrap().to_owned(),
                bob.user_id().unwrap().to_owned(),
            ),
        ));
        let (event, _room_key) =
            send_encrypted(&matrix_mock_server, &alice, room_id, request_id, content).await;

        let event_cache = bob.event_cache().unwrap();
        // Drive the real resolution future ourselves so we can suspend
        // exactly at its lease acquisition, without a timer or another sync.
        event_cache.drop_handles.redecryptor.get().unwrap().abort();
        let (room_cache, _) = event_cache.room(room_id).await.unwrap();
        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_event(event.clone()),
        )
        .await;
        assert_appended_as_utds(&mut subscriber, 1).await;

        let keys = alice
            .olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .store()
            .export_room_keys(|session| session.room_id() == room_id)
            .await
            .unwrap();
        assert!(!keys.is_empty());
        let new_room = room_id!("!new:localhost");
        bob.base_client().get_or_create_room(new_room, RoomState::Joined);
        let applying = bob.applying_sync().await;
        bob.olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .store()
            .import_exported_room_keys(keys, |_, _| {})
            .await
            .unwrap();
        let decrypted = bob
            .get_room(room_id)
            .unwrap()
            .decrypt_event(event.cast_ref_unchecked::<OriginalSyncRoomEncryptedEvent>(), None)
            .await
            .unwrap();
        assert_let!(TimelineEventKind::Decrypted(decrypted_event) = decrypted.kind);
        assert!(super::late_verification_event(&decrypted_event.event).is_some());
        let resolution = event_cache.inner.on_resolved_utds(
            room_id,
            vec![super::ResolvedUtd {
                event_id: request_id.to_owned(),
                decrypted_event,
                actions: None,
            }],
            true,
        );
        futures_util::pin_mut!(resolution);
        assert!(futures_util::poll!(&mut resolution).is_pending());

        // The sync must still be able to take the room map for writing.
        timeout(event_cache.room(new_room), Duration::from_secs(2))
            .await
            .expect("the sync opens the cache of a new room")
            .unwrap();
        applying.commit();
        resolution.await.unwrap();

        // Then the request is taken in.
        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { .. })) =
                subscriber.recv()
        );
        let alice_id = alice.user_id().unwrap();
        assert!(bob.encryption().get_verification_request(alice_id, request_id).await.is_some());
    }

    // Changed for Dirac: what the verification machine answers to an event
    // decrypted late goes out at once. No sync response carries it, so it
    // would otherwise wait for the next one, a long poll away.
    #[async_test]
    async fn test_reply_to_verification_event_decrypted_late_is_sent() {
        use ruma::events::{
            key::verification::VerificationMethod,
            room::message::{KeyVerificationRequestEventContent, MessageType},
        };

        let room_id = room_id!("!test:localhost");
        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, true, false).await;
        let alice_id = alice.user_id().unwrap();
        let request_id = event_id!("$request");

        // Alice asks, and Bob reads the request in time and accepts it.
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            KeyVerificationRequestEventContent::new(
                "Alice asks to verify".to_owned(),
                vec![VerificationMethod::SasV1],
                alice.device_id().unwrap().to_owned(),
                bob.user_id().unwrap().to_owned(),
            ),
        ));
        let (event, room_key) =
            send_encrypted(&matrix_mock_server, &alice, room_id, request_id, content).await;
        sync_room_keys(&matrix_mock_server, &bob, &[room_key]).await;
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_event(event),
        )
        .await;
        let request = bob
            .encryption()
            .get_verification_request(alice_id, request_id)
            .await
            .expect("Bob knows the request");
        {
            let _send = matrix_mock_server
                .mock_room_send()
                .expect_any_access_token()
                .ok(event_id!("$ready"))
                .mount_as_scoped()
                .await;
            let _to_device = matrix_mock_server
                .mock_send_to_device()
                .expect_any_access_token()
                .ok()
                .mount_as_scoped()
                .await;
            request.accept().await.unwrap();
        }
        assert!(request.is_ready());

        // Alice starts with a method Bob cannot use, under a new room key.
        alice.get_room(room_id).unwrap().discard_room_key().await.unwrap();
        let (start, start_key) = {
            let (event_receiver, mock) = matrix_mock_server
                .mock_room_send()
                .ok_with_capture(event_id!("$start"), alice_id.to_owned());
            let _send = mock.mock_once().mount_as_scoped().await;
            let (_to_device, room_key) =
                matrix_mock_server.mock_capture_put_to_device(alice_id).await;
            alice
                .get_room(room_id)
                .unwrap()
                .send_raw(
                    "m.key.verification.start",
                    json!({
                        "from_device": alice.device_id().unwrap(),
                        "method": "m.sas.v1",
                        "key_agreement_protocols": ["org.example.unknown"],
                        "hashes": ["sha256"],
                        "message_authentication_codes": ["hkdf-hmac-sha256.v2"],
                        "short_authentication_string": ["decimal"],
                        "m.relates_to": { "rel_type": "m.reference", "event_id": request_id },
                    }),
                )
                .await
                .unwrap();
            let start: Raw<AnySyncTimelineEvent> = event_receiver.await.unwrap();
            (start, timeout(room_key, Duration::from_secs(1)).await.unwrap())
        };

        let event_cache = bob.event_cache().unwrap();
        let (room_cache, _) = event_cache.room(room_id).await.unwrap();
        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_event(start),
        )
        .await;
        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { .. })) =
                subscriber.recv()
        );

        // The key arrives without anything else to sync: the start is read
        // late, Bob refuses it, and his cancellation goes out by itself.
        let room_sends = || async {
            matrix_mock_server
                .server()
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|request| request.url.path().contains(&format!("/rooms/{room_id}/send/")))
                .count()
        };
        let before = room_sends().await;
        let _send = matrix_mock_server
            .mock_room_send()
            .expect_any_access_token()
            .ok(event_id!("$cancel"))
            .mount_as_scoped()
            .await;
        matrix_mock_server
            .mock_sync()
            .ok_and_run(&bob, |builder| {
                builder.add_to_device_event(start_key.deserialize_as().unwrap());
            })
            .await;
        // The sync sends what is queued once it is through, so the redecryptor
        // must act after it to show anything: wait for its update first.
        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { .. })) =
                subscriber.recv()
        );
        let mut sent = false;
        for _ in 0..50 {
            if room_sends().await > before {
                sent = true;
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(sent, "the cancellation is sent without waiting for another sync");
    }

    #[cfg(feature = "experimental-search")]
    #[async_test]
    async fn test_redecrypted_event_is_indexed() {
        let room_id = room_id!("!test:localhost");
        let event_id = event_id!("$some_id");

        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, true, false).await;

        let (event, room_key) = send_encrypted(
            &matrix_mock_server,
            &alice,
            room_id,
            event_id,
            RoomMessageEventContent::text_plain("It's a secret to everybody"),
        )
        .await;

        let event_cache = bob.event_cache().unwrap();
        let (room_cache, _) = event_cache.room(room_id).await.unwrap();
        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();

        // Bob receives the event as a UTD, which can't be indexed.
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_event(event),
        )
        .await;
        assert_let_timeout!(Ok(RoomEventCacheUpdate::UpdateTimelineEvents(_)) = subscriber.recv());

        let room = bob.get_room(room_id).unwrap();
        assert!(room.search("secret", 5, None).await.unwrap().events.is_empty());

        // Once the room key arrives, the event is redecrypted…
        sync_room_keys(&matrix_mock_server, &bob, &[room_key]).await;
        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(_)) = subscriber.recv()
        );

        // … and indexed.
        let mut results = Vec::new();
        for _ in 0..50 {
            results = room.search("secret", 5, None).await.unwrap().events;
            if !results.is_empty() {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(results.len(), 1, "the redecrypted event should be indexed");
        assert_eq!(results[0].1, event_id);
    }

    #[async_test]
    async fn test_a_new_ratchet_does_not_vouch_for_previously_decrypted_text() {
        use matrix_sdk_base::crypto::{
            olm::{InboundGroupSession, SenderData},
            store::CryptoStore,
        };
        use vodozemac::{
            Curve25519SecretKey, Ed25519SecretKey,
            megolm::{GroupSession, SessionConfig},
        };

        let room_id = room_id!("!room:example.org");
        let event_id = event_id!("$stored");
        let sender = user_id!("@writer:example.org");
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_joined_room(&client, room_id).await;
        let cache = client.event_cache().unwrap();
        let (room_cache, _handles) = cache.room(room_id).await.unwrap();

        let mut original = GroupSession::new(SessionConfig::version_1());
        let mut replacement =
            serde_json::to_value(GroupSession::new(SessionConfig::version_1()).pickle()).unwrap();
        // The session ID is the public signing key. Keep it while replacing
        // the ratchet, as can happen with an imported key of the same ID.
        replacement["signing_key"] =
            serde_json::to_value(original.pickle()).unwrap()["signing_key"].clone();
        let replacement = GroupSession::from_pickle(serde_json::from_value(replacement).unwrap());
        assert_eq!(original.session_id(), replacement.session_id());

        let curve = Curve25519PublicKey::from(&Curve25519SecretKey::new());
        let signing = Ed25519SecretKey::new().public_key();
        let inbound = |outbound: &GroupSession, sender_data| {
            InboundGroupSession::new(
                curve,
                signing,
                room_id,
                &outbound.session_key(),
                sender_data,
                None,
                EventEncryptionAlgorithm::MegolmV1AesSha2,
                None,
                false,
            )
            .unwrap()
        };
        let imported = inbound(&original, SenderData::unknown()).export().await;
        let direct = inbound(
            &replacement,
            SenderData::sender_verified(sender, device_id!("WRITER"), signing),
        );
        {
            let machine = client.olm_machine_for_testing().await;
            machine
                .as_ref()
                .unwrap()
                .store()
                .import_exported_room_keys(vec![imported], |_, _| {})
                .await
                .unwrap();
        }

        let ciphertext = original.encrypt(
            json!({
                "room_id": room_id, "type": "m.room.message",
                "content": { "msgtype": "m.text", "body": "original text" },
            })
            .to_string(),
        );
        let raw = Raw::new(&json!({
            "type": "m.room.encrypted", "sender": sender, "event_id": event_id,
            "origin_server_ts": 1, "content": {
                "algorithm": "m.megolm.v1.aes-sha2", "ciphertext": ciphertext.to_base64(),
                "session_id": original.session_id(), "sender_key": curve.to_base64(),
                "device_id": "WRITER",
            },
        }))
        .unwrap();
        let raw = raw
            .cast_ref_unchecked::<ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent>();
        let stored = room.decrypt_event(raw, None).await.unwrap();
        let TimelineEventKind::Decrypted(decrypted) = stored.kind.clone() else {
            panic!("the imported ratchet decrypts the message");
        };
        assert_matches!(
            decrypted.encryption_info.verification_state,
            VerificationState::Unverified(_)
        );
        room_cache.state().write().await.unwrap().save_events([stored]).await.unwrap();

        {
            let machine = client.olm_machine_for_testing().await;
            let store = machine.as_ref().unwrap().store();
            // The store's direct-over-imported merge chooses this ratchet.
            CryptoStore::save_inbound_group_sessions(&**store, vec![direct], None).await.unwrap();
        }
        let current = room.get_encryption_info(&replacement.session_id(), sender).await.unwrap();
        assert_eq!(current.verification_state, VerificationState::Verified);
        assert!(room.decrypt_event(raw, None).await.unwrap().encryption_info().is_none());
        cache
            .inner
            .update_encryption_info_for_events(&room, vec![(event_id.to_owned(), decrypted)])
            .await
            .unwrap();
        let stored = room_cache.find_event(event_id).await.unwrap().unwrap();
        assert_ne!(
            stored.encryption_info().unwrap().verification_state,
            VerificationState::Verified,
            "the replacement ratchet could not authenticate this text"
        );
    }

    #[async_test]
    async fn test_a_focused_only_event_refreshes_its_shield() {
        use matrix_sdk_base::{
            crypto::{
                olm::{InboundGroupSession, SenderData},
                store::CryptoStore,
            },
            deserialized_responses::TimelineEvent,
        };
        use vodozemac::{
            Curve25519SecretKey, Ed25519SecretKey,
            megolm::{GroupSession, SessionConfig},
        };

        use crate::{
            event_cache::caches::event_focused::EventFocusThreadMode,
            test_utils::mocks::RoomContextResponseTemplate,
        };

        let room_id = room_id!("!room:example.org");
        let id = event_id!("$only-in-context");
        let sender = user_id!("@writer:example.org");
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        server.sync_joined_room(&client, room_id).await;

        let mut outbound = GroupSession::new(SessionConfig::version_1());
        let curve = Curve25519PublicKey::from(&Curve25519SecretKey::new());
        let signing = Ed25519SecretKey::new().public_key();
        let inbound = |sender_data| {
            InboundGroupSession::new(
                curve,
                signing,
                room_id,
                &outbound.session_key(),
                sender_data,
                None,
                EventEncryptionAlgorithm::MegolmV1AesSha2,
                None,
                false,
            )
            .unwrap()
        };
        let unknown = inbound(SenderData::unknown());
        {
            let machine = client.olm_machine_for_testing().await;
            let store = machine.as_ref().unwrap().store();
            CryptoStore::save_inbound_group_sessions(&**store, vec![unknown], None).await.unwrap();
        }
        let ciphertext = outbound.encrypt(
            json!({
                "room_id": room_id, "type": "m.room.message",
                "content": { "msgtype": "m.text", "body": "found only by jumping to it" },
            })
            .to_string(),
        );
        let raw = Raw::new(&json!({
            "type": "m.room.encrypted", "sender": sender, "event_id": id,
            "origin_server_ts": 1, "content": {
                "algorithm": "m.megolm.v1.aes-sha2", "ciphertext": ciphertext.to_base64(),
                "session_id": outbound.session_id(), "sender_key": curve.to_base64(),
                "device_id": "WRITER",
            },
        }))
        .unwrap()
        .cast_unchecked();
        server
            .mock_room_event_context()
            .match_event_id()
            .ok(RoomContextResponseTemplate::new(TimelineEvent::from_plaintext(raw)))
            .mount()
            .await;
        let cache = client.event_cache().unwrap();
        let (focus, _) =
            cache.event_focused(room_id, id, EventFocusThreadMode::Automatic, 1).await.unwrap();
        let caches = cache.inner.all_caches_for_room(room_id).await.unwrap();
        assert!(caches.room.find_event(id).await.unwrap().is_none());
        let entry = focus.events().await.unwrap().pop().unwrap();
        let info = entry.encryption_info().expect("the focused copy is decrypted");
        assert_matches!(info.verification_state, VerificationState::Unverified(_));
        let session_id = info.session_id().unwrap().to_owned();

        // The same ratchet, now known to come from a verified device.
        {
            let machine = client.olm_machine_for_testing().await;
            let store = machine.as_ref().unwrap().store();
            let mut session =
                store.get_inbound_group_session(room_id, &session_id).await.unwrap().unwrap();
            session.sender_data =
                SenderData::sender_verified(sender, device_id!("WRITER"), signing);
            CryptoStore::save_inbound_group_sessions(&**store, vec![session], None).await.unwrap();
        }

        cache.inner.update_encryption_info(room_id, &BTreeSet::from([session_id])).await.unwrap();
        let updated = focus.events().await.unwrap().pop().unwrap();
        assert_eq!(
            updated.encryption_info().unwrap().verification_state,
            VerificationState::Verified
        );
    }

    /// A key that comes for a message that is only in the store: no loaded
    /// event changes, but the room can be read further.
    #[async_test]
    async fn test_a_key_for_a_message_only_stored_is_announced() {
        let room_id = room_id!("!test:localhost");
        let id = event_id!("$sealed");
        let (alice, bob, server, _) = set_up_clients(room_id, true, false).await;
        let content = RoomMessageEventContent::text_plain("It's a secret to everybody");
        let (event, room_key) = send_encrypted(&server, &alice, room_id, id, content).await;

        // A sync that left some out follows: only what it brought stays loaded.
        let joined = || JoinedRoomBuilder::new(room_id);
        sync_room(&server, &bob, joined().add_timeline_event(event)).await;
        let later = EventFactory::new().room(room_id).sender(alice.user_id().unwrap());
        let later = later.text_msg("later").event_id(event_id!("$later"));
        let limited = joined().add_timeline_event(later).set_timeline_limited();
        sync_room(&server, &bob, limited.set_timeline_prev_batch("gap")).await;
        let event_cache = bob.event_cache().unwrap();
        let (room, _drop_handles) = event_cache.room(room_id).await.unwrap();
        let loaded = async || {
            let events = room.events().await.unwrap();
            events.iter().map(|event| event.event_id().unwrap().to_owned()).collect::<Vec<_>>()
        };
        for _ in 0..100 {
            if loaded().await == [owned_event_id!("$later")] {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(loaded().await, [owned_event_id!("$later")]);

        let mut updates = event_cache.subscribe_to_room_generic_updates();
        sync_room_keys(&server, &bob, &[room_key]).await;
        assert_let_timeout!(Ok(update) = updates.recv());
        assert_eq!(update.room_id, room_id);

        assert_eq!(loaded().await, [owned_event_id!("$later")], "it is still only in the store");
        let sealed = room.find_event(id).await.unwrap().unwrap();
        assert_matches!(sealed.kind, TimelineEventKind::Decrypted { .. });
    }

    #[async_test]
    async fn test_redecryptor_updating_encryption_info() {
        let bob_span = tracing::info_span!("bob");

        let room_id = room_id!("!test:localhost");

        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, false, false).await;

        let (event, room_key) = send_encrypted(
            &matrix_mock_server,
            &alice,
            room_id,
            event_id!("$some_id"),
            RoomMessageEventContent::text_plain("It's a secret to everybody"),
        )
        .await;

        // Let's now see what Bob's event cache does.

        let event_cache = bob.event_cache().unwrap();
        let (room_cache, _) = event_cache
            .room(room_id)
            .instrument(bob_span.clone())
            .await
            .expect("We should be able to get to the event cache for a specific room");

        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();
        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // Let us forward the event to Bob.
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_event(event),
        )
        .instrument(bob_span.clone())
        .await;

        // Alright, Bob has received an update from the cache.

        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );

        // There should be a single new event, and it should be a UTD as we did
        // not receive the room key yet.
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Append { values } = &diffs[0]);
        assert_eq!(values.len(), 1);
        assert_matches!(&values[0].kind, TimelineEventKind::UnableToDecrypt { .. });

        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);
        assert!(generic_stream.is_empty());

        // Now we send the room key to Bob.
        sync_room_keys(&matrix_mock_server, &bob, &[room_key]).instrument(bob_span.clone()).await;

        // Bob should receive a new update from the cache.
        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );

        // It should replace the UTD with a decrypted event.
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Set { index: 0, value } = &diffs[0]);
        assert_matches!(&value.kind, TimelineEventKind::Decrypted { .. });

        let encryption_info = value.encryption_info().unwrap();
        assert_matches!(&encryption_info.verification_state, VerificationState::Unverified(_));

        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);
        assert!(generic_stream.is_empty());

        let session_id = encryption_info.session_id().unwrap().to_owned();
        let alice_user_id = alice.user_id().unwrap();

        // Alice now creates the identity.
        alice
            .encryption()
            .bootstrap_cross_signing(None)
            .await
            .expect("Alice should be able to create the cross-signing keys");

        bob.update_tracked_users_for_testing([alice_user_id]).instrument(bob_span.clone()).await;
        matrix_mock_server
            .mock_sync()
            .ok_and_run(&bob, |builder| {
                builder.add_change_device(alice_user_id);
            })
            .instrument(bob_span.clone())
            .await;

        bob.event_cache().unwrap().request_decryption(DecryptionRetryRequest {
            room_id: room_id.into(),
            utd_session_ids: BTreeSet::new(),
            refresh_info_session_ids: BTreeSet::from([session_id]),
        });

        // Bob should again receive a new update from the cache, this time
        // updating the encryption info.
        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );

        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Set { index: 0, value } = &diffs[0]);
        assert_matches!(&value.kind, TimelineEventKind::Decrypted { .. });
        let encryption_info = value.encryption_info().unwrap();

        assert_matches!(
            &encryption_info.verification_state,
            VerificationState::Unverified(_),
            "The event should now know about the identity but still be unverified"
        );

        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);
        assert!(generic_stream.is_empty());
    }

    #[async_test]
    async fn test_event_is_redecrypted_even_if_key_arrives_while_event_processing() {
        let room_id = room_id!("!test:localhost");

        let (alice, bob, matrix_mock_server, delayed_store) =
            set_up_clients(room_id, true, true).await;

        let delayed_store = delayed_store.unwrap();

        let (event, room_key) = send_encrypted(
            &matrix_mock_server,
            &alice,
            room_id,
            event_id!("$some_id"),
            RoomMessageEventContent::text_plain("It's a secret to everybody"),
        )
        .await;

        let event_cache = bob.event_cache().unwrap();

        // Let's now see what Bob's event cache does.
        let (room_cache, _) = event_cache
            .room(room_id)
            .await
            .expect("We should be able to get to the event cache for a specific room");

        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();
        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // Custom type to mock the `/sync` endpoints.
        struct Responder<'a> {
            sync_response_builder: Mutex<(usize, SyncResponseBuilder)>,
            room_id: &'a RoomId,
            event: Raw<AnySyncTimelineEvent>,
            room_key: Raw<EncryptedToDeviceEvent>,
        }

        impl<'a> Responder<'a> {
            fn new(
                room_id: &'a RoomId,
                event: Raw<AnySyncTimelineEvent>,
                room_key: Raw<EncryptedToDeviceEvent>,
            ) -> Self {
                Self {
                    sync_response_builder: Mutex::new((0, SyncResponseBuilder::new())),
                    room_id,
                    event,
                    room_key,
                }
            }
        }

        impl<'a> Respond for Responder<'a> {
            fn respond(&self, _request: &Request) -> ResponseTemplate {
                let (nth_sync, sync_response_builder) = &mut *self.sync_response_builder.lock();

                match nth_sync {
                    // First request for `sync_room`.
                    0 => {
                        *nth_sync = 1;
                        ResponseTemplate::new(200).set_body_json(
                            sync_response_builder
                                .add_joined_room(
                                    JoinedRoomBuilder::new(self.room_id)
                                        .add_timeline_event(self.event.clone()),
                                )
                                .build_json_sync_response(),
                        )
                    }

                    // Second request for `sync_room_keys`.
                    1 => {
                        *nth_sync = 2;
                        ResponseTemplate::new(200).set_body_json(
                            sync_response_builder
                                .add_to_device_event(self.room_key.deserialize_as().unwrap())
                                .build_json_sync_response(),
                        )
                    }

                    _ => panic!("`/sync` is called once too much"),
                }
            }
        }

        let mock = matrix_mock_server
            .mock_sync()
            .respond_with(Responder::new(room_id, event, room_key))
            .mount_as_scoped()
            .await;

        let sync_room = spawn({
            let bob = bob.clone();

            // Let us forward the event to Bob, immediately. It will stop
            // before persisting everything in the store.
            async move {
                let _ = bob.sync_once(Default::default()).await.unwrap();
            }
        });

        let sync_room_keys = spawn({
            let bob = bob.clone();

            // Now we send the room key to Bob, let's say after a delay of
            // 1sec, so that the Event Cache had time to start handling the
            // event and being blocked when persisting it.
            async move {
                // Wait on `sync_room` to hang.
                sleep(Duration::from_secs(1)).await;

                let _ = bob.sync_once(Default::default()).await.unwrap();

                // Allow the redecryptor some time to retry any UTDs.
                sleep(Duration::from_millis(100)).await;
            }
        });

        let delay = spawn({
            // Unblock `sync_room` after 2 secs, so that `sync_room_keys` has
            // finished before `sync_room` finishes.
            async move {
                sleep(Duration::from_secs(2)).await;
                info!("Stopping the delay");
                delayed_store.unblock_writes();
                delayed_store.wait_for_write_to_finish().await;
            }
        });

        assert!(
            join_all([sync_room, sync_room_keys, delay]).await.into_iter().all(|res| res.is_ok()),
            "all tasks should succeed"
        );

        drop(mock);

        // The first decryption attempt has failed because the first sync (the
        // one with the event) did not contain the room key. The decryptor has
        // later received the room key.

        // Alright, Bob has received an update from the cache.
        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );

        // There should be a single new event, and it should be a UTD as we did
        // not receive the room key yet.
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Append { values } = &diffs[0]);
        assert_eq!(values.len(), 1);
        assert_matches!(&values[0].kind, TimelineEventKind::UnableToDecrypt { .. });

        // And the companion generic update.
        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);

        // Bob should receive a new update from the cache.
        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );

        // It should replace the UTD with a decrypted event.
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Set { index, value } = &diffs[0]);
        assert_eq!(*index, 0);
        assert_matches!(&value.kind, TimelineEventKind::Decrypted { .. });

        // And the companion generic update.
        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);
        assert!(generic_stream.is_empty());
    }

    #[async_test]
    async fn test_event_is_redecrypted_even_if_redecryptor_busy() {
        let room_id = room_id!("!test:localhost");

        let (alice, bob, matrix_mock_server, delayed_store) =
            set_up_clients(room_id, true, true).await;

        let delayed_store = delayed_store.unwrap();

        // Send enough messages to exceed the capacity of the internal channel
        // used by OlmMachine's room key stream, each with a unique room key so
        // Bob's channel fills up. See `CryptoStoreWrapper::new`.
        const EVENT_COUNT: usize = ROOM_KEYS_RECEIVED_CAPACITY + 15;
        let (events, room_keys) =
            send_encrypted_with_unique_keys(&matrix_mock_server, &alice, room_id, EVENT_COUNT)
                .await;

        let event_cache = bob.event_cache().unwrap();

        // Fetch a reference to Bob's event cache so we can listen to cache
        // updates.
        let (room_cache, _) = event_cache
            .room(room_id)
            .await
            .expect("We should be able to get to the event cache for a specific room");

        // Set up the necessary subscriptions.
        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();
        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();
        let mut reports = event_cache.subscribe_to_decryption_reports();

        // Mock the first sync request made by `sync_room`
        let _sync_guard = matrix_mock_server
            .mock_sync()
            .ok(|builder| {
                builder.add_joined_room(JoinedRoomBuilder::new(room_id).add_timeline_bulk(events));
            })
            .mock_once()
            .mount_as_scoped()
            .await;

        let sync_room = spawn({
            let bob = bob.clone();

            // Let us forward the events to Bob, immediately. This will block
            // before persisting everything in the store (since we're using a
            // delayed store).
            async move {
                let _ = bob.sync_once(Default::default()).await.unwrap();
            }
        });

        // The `sync_room` task should attempt to write into the store, which in
        // turn should notify us this is the case.
        timeout(delayed_store.wait_for_write_to_start(), Duration::from_secs(5))
            .await
            .expect("`sync_room` should start writing to the event cache store");

        // Deliver each room key in its own sync, so each one is a separate
        // broadcast on the room key stream. With R2D2 blocked on the event
        // cache, this overflows the stream's capacity.
        for key in room_keys {
            let _mock = matrix_mock_server
                .mock_sync()
                .ok(|builder| {
                    // Report a full set of one-time keys, otherwise Bob
                    // generates new ones on every sync, and every crypto
                    // store commit slows down as his account grows.
                    builder
                        .set_one_time_keys_count(50)
                        .add_to_device_event(key.deserialize_as().unwrap());
                })
                .mock_once()
                .mount_as_scoped()
                .await;

            bob.sync_once(Default::default()).await.unwrap();
        }

        // Unblock the `sync_room` task.
        info!("Stopping the delay");
        delayed_store.unblock_writes();
        delayed_store.wait_for_write_to_finish().await;

        sync_room.await.expect("sync_room should succeed");

        drop(_sync_guard);

        // The first decryption attempts should fail because the first sync
        // (the one with the events) did not contain any room keys. The
        // redecryptor receives the room keys later.

        // All events should be appended as UTDs, as we did not receive the room
        // keys yet.
        assert_appended_as_utds(&mut subscriber, EVENT_COUNT).await;

        // And the companion generic update.
        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);

        // Collect updates from the event cache until every event was decrypted.
        assert_all_decrypted(&mut subscriber, EVENT_COUNT, Duration::from_secs(1)).await;

        // R2D2 must never have missed a room key. Without the collator, the
        // room key stream lags and R2D2 falls back to a `Lagging` report.
        while let Some(Some(report)) = reports.next().now_or_never() {
            assert_matches!(
                report,
                Ok(RedecryptorReport::ResolvedUtds { .. }),
                "R2D2 should not have lagged"
            );
        }
    }

    /// Changed for Dirac: the keys of a room that come together, as a
    /// restored backup brings them, are retried with one read of the room's
    /// events, not one read per key.
    #[async_test]
    async fn test_room_keys_received_together_are_retried_with_one_read() {
        let room_id = room_id!("!test:localhost");

        let (alice, bob, matrix_mock_server, store) = set_up_clients(room_id, true, true).await;
        let store = store.unwrap();
        store.unblock_writes();

        const EVENT_COUNT: usize = 20;
        let (events, room_keys) =
            send_encrypted_with_unique_keys(&matrix_mock_server, &alice, room_id, EVENT_COUNT)
                .await;

        let event_cache = bob.event_cache().unwrap();
        let (room_cache, _) = event_cache.room(room_id).await.unwrap();
        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();

        // The events come first, without their keys.
        {
            let _guard = matrix_mock_server
                .mock_sync()
                .ok(|builder| {
                    builder
                        .add_joined_room(JoinedRoomBuilder::new(room_id).add_timeline_bulk(events));
                })
                .mock_once()
                .mount_as_scoped()
                .await;
            bob.sync_once(Default::default()).await.unwrap();
        }
        assert_appended_as_utds(&mut subscriber, EVENT_COUNT).await;

        // Both ways of reading a room's events are counted: one per session,
        // as before, and one for several sessions.
        let reads =
            || store.calls_to("get_room_events") + store.calls_to("get_room_events_of_sessions");
        let reads_before = reads();

        // Then all their keys, in one sync.
        {
            let _guard = matrix_mock_server
                .mock_sync()
                .ok(|builder| {
                    builder.set_one_time_keys_count(50);
                    for key in &room_keys {
                        builder.add_to_device_event(key.deserialize_as().unwrap());
                    }
                })
                .mock_once()
                .mount_as_scoped()
                .await;
            bob.sync_once(Default::default()).await.unwrap();
        }

        assert_all_decrypted(&mut subscriber, EVENT_COUNT, Duration::from_secs(2)).await;

        // One read for the undecryptable events, one for the encryption
        // info of the others, which comes after them; one per key would be
        // 40. Both are waited for, then a little longer for any more.
        timeout(
            async {
                while reads() - reads_before < 2 {
                    sleep(Duration::from_millis(10)).await;
                }
            },
            Duration::from_secs(2),
        )
        .await
        .expect("the room's events were read for both passes");
        sleep(Duration::from_millis(200)).await;
        let reads = reads() - reads_before;
        assert_eq!(reads, 2, "{EVENT_COUNT} keys of one room took {reads} reads of its events");
    }

    /// Changed for Dirac: a key that starts after an event is not tried on
    /// it, and an event held twice is tried once.
    #[async_test]
    async fn test_events_are_tried_once_and_only_where_the_key_reaches() {
        let room_id = room_id!("!reach:localhost");
        let first_id = event_id!("$reach-first");
        let second_id = event_id!("$reach-second");
        let attempts = |event_id: &EventId| {
            super::DECRYPTION_ATTEMPTS.lock().unwrap().get(event_id).copied().unwrap_or(0)
        };

        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, true, false).await;
        let (first, _) = send_encrypted(
            &matrix_mock_server,
            &alice,
            room_id,
            first_id,
            RoomMessageEventContent::text_plain("first"),
        )
        .await;
        // The second message of the session shares no new key.
        let second: Raw<AnySyncTimelineEvent> = {
            let (event_receiver, mock) = matrix_mock_server
                .mock_room_send()
                .ok_with_capture(second_id, alice.user_id().unwrap());
            let _send_guard = mock.mock_once().mount_as_scoped().await;
            alice
                .get_room(room_id)
                .unwrap()
                .send(RoomMessageEventContent::text_plain("second"))
                .await
                .unwrap();
            event_receiver.await.unwrap()
        };

        let event_cache = bob.event_cache().unwrap();
        let (room_cache, _) = event_cache.room(room_id).await.unwrap();
        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_bulk([first, second.clone()]),
        )
        .await;
        assert_appended_as_utds(&mut subscriber, 2).await;

        // Bob gets the session from its second message on, as a backup or a
        // forward can give it.
        let session_id =
            second.get_field::<serde_json::Value>("content").unwrap().unwrap()["session_id"]
                .as_str()
                .unwrap()
                .to_owned();
        let exported = {
            let olm = alice.olm_machine_for_testing().await;
            let store = olm.as_ref().unwrap().store();
            let session = store.get_inbound_group_session(room_id, &session_id).await.unwrap();
            session.unwrap().export_at_index(1).await
        };
        bob.olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .store()
            .import_exported_room_keys(vec![exported], |_, _| {})
            .await
            .unwrap();

        assert_let_timeout!(
            Duration::from_secs(1),
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Set { index, value } = &diffs[0]);
        assert_eq!(*index, 1);
        assert_matches!(&value.kind, TimelineEventKind::Decrypted { .. });
        assert_eq!(attempts(first_id), 0, "the key does not reach the first message");

        // An event both in the store and in a focused cache comes twice.
        let tried = attempts(second_id);
        event_cache
            .inner
            .retry_decryption_for_events(
                room_id,
                vec![(second_id.to_owned(), second.clone()), (second_id.to_owned(), second)],
            )
            .await
            .unwrap();
        assert_eq!(attempts(second_id), tried + 1, "the event is tried once");
    }

    /// Changed for Dirac: a result prepared from a copy read before a
    /// redaction never replaces the redacted copy, and tells the other
    /// caches not to resolve theirs either.
    #[async_test]
    async fn test_a_redacted_event_is_not_replaced_by_its_decrypted_copy() {
        use std::sync::Arc;

        use matrix_sdk_base::deserialized_responses::{
            AlgorithmInfo, DecryptedRoomEvent, EncryptionInfo, TimelineEvent, UnableToDecryptInfo,
        };

        use super::{MaybeResolvedEvent, ResolvedUtd};

        let encrypted = |unsigned: serde_json::Value| {
            TimelineEvent::from_utd(
                Raw::new(&json!({
                    "type": "m.room.encrypted",
                    "event_id": "$secret",
                    "sender": "@alice:localhost",
                    "origin_server_ts": 1,
                    "content": {},
                    "unsigned": unsigned,
                }))
                .unwrap()
                .cast_unchecked(),
                UnableToDecryptInfo {
                    session_id: Some("session".to_owned()),
                    reason: UnableToDecryptReason::MissingMegolmSession { withheld_code: None },
                },
            )
        };
        let resolved = || {
            MaybeResolvedEvent::NotYet(ResolvedUtd {
                event_id: owned_event_id!("$secret"),
                decrypted_event: DecryptedRoomEvent {
                    event: Raw::new(&json!({
                        "type": "m.room.message",
                        "event_id": "$secret",
                        "sender": "@alice:localhost",
                        "origin_server_ts": 1,
                        "room_id": "!test:localhost",
                        "content": { "msgtype": "m.text", "body": "It's a secret to everybody" },
                    }))
                    .unwrap()
                    .cast_unchecked(),
                    encryption_info: Arc::new(EncryptionInfo {
                        sender: user_id!("@alice:localhost").to_owned(),
                        sender_device: None,
                        forwarder: None,
                        algorithm_info: AlgorithmInfo::MegolmV1AesSha2 {
                            curve25519_key: "key".to_owned(),
                            sender_claimed_keys: Default::default(),
                            session_id: Some("session".to_owned()),
                            ratchet_id: None,
                        },
                        verification_state: VerificationState::Verified,
                    }),
                    unsigned_encryption_info: None,
                },
                actions: None,
            })
        };

        // The copy is still the one that was read: it is replaced.
        assert!(matches!(
            resolved().try_resolve_event(encrypted(json!({}))),
            MaybeResolvedEvent::Resolved(_)
        ));

        // A redaction reached the cache meanwhile: it is not.
        let redacted = encrypted(json!({
            "redacted_because": {
                "type": "m.room.redaction",
                "event_id": "$redaction",
                "sender": "@alice:localhost",
                "origin_server_ts": 2,
                "redacts": "$secret",
                "content": {},
            },
        }));
        let outcome = resolved().try_resolve_event(redacted);
        assert!(matches!(outcome, MaybeResolvedEvent::Redacted(_)));

        // Another cache holding the old copy gets the redacted form.
        assert!(matches!(
            outcome.try_resolve_event(encrypted(json!({}))),
            MaybeResolvedEvent::Redacted(_)
        ));
    }

    /// Changed for Dirac: a decrypted copy prepared before a redaction
    /// reached the cache leaves the stored, redacted row as it is, and no
    /// subscriber is sent the text.
    #[async_test]
    async fn test_a_redaction_that_came_first_keeps_the_text_out_of_the_cache() {
        let room_id = room_id!("!test:localhost");
        let event_id = event_id!("$secret");

        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, true, false).await;
        let (event, room_key) = send_encrypted(
            &matrix_mock_server,
            &alice,
            room_id,
            event_id,
            RoomMessageEventContent::text_plain("It's a secret to everybody"),
        )
        .await;

        let event_cache = bob.event_cache().unwrap();
        let (room_cache, _) = event_cache.room(room_id).await.unwrap();
        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();

        // The message comes without its key, then its redaction.
        matrix_mock_server
            .mock_sync()
            .ok_and_run(&bob, |builder| {
                builder.add_joined_room(
                    JoinedRoomBuilder::new(room_id).add_timeline_event(event.clone()),
                );
            })
            .await;
        assert_appended_as_utds(&mut subscriber, 1).await;
        let redaction = EventFactory::new()
            .room(room_id)
            .sender(alice.user_id().unwrap())
            .redaction(event_id)
            .event_id(event_id!("$redaction"));
        matrix_mock_server
            .mock_sync()
            .ok_and_run(&bob, |builder| {
                builder
                    .add_joined_room(JoinedRoomBuilder::new(room_id).add_timeline_event(redaction));
            })
            .await;
        let redacted = |event: &matrix_sdk_base::deserialized_responses::TimelineEvent| {
            super::is_redacted(event)
        };
        timeout(
            async {
                while !room_cache.find_event(event_id).await.unwrap().as_ref().is_some_and(redacted)
                {
                    sleep(Duration::from_millis(10)).await;
                }
            },
            Duration::from_secs(2),
        )
        .await
        .expect("the message was redacted in the cache");

        // Its key arrives, and a decrypted copy of what was read before the
        // redaction is given to the cache.
        matrix_mock_server
            .mock_sync()
            .ok_and_run(&bob, |builder| {
                builder.add_to_device_event(room_key.deserialize_as().unwrap());
            })
            .await;
        let decrypted = bob
            .get_room(room_id)
            .unwrap()
            .decrypt_event(event.cast_ref_unchecked::<OriginalSyncRoomEncryptedEvent>(), None)
            .await
            .unwrap();
        assert_let!(TimelineEventKind::Decrypted(decrypted_event) = decrypted.kind);
        event_cache
            .inner
            .on_resolved_utds(
                room_id,
                vec![super::ResolvedUtd {
                    event_id: event_id.to_owned(),
                    decrypted_event,
                    actions: None,
                }],
                true,
            )
            .await
            .unwrap();

        // The stored row is still the redacted one, and no subscriber got the
        // text.
        let stored = room_cache.find_event(event_id).await.unwrap().unwrap();
        assert!(redacted(&stored), "the redacted row was replaced");
        assert!(!matches!(stored.kind, TimelineEventKind::Decrypted(_)));
        while let Some(Ok(update)) = subscriber.recv().now_or_never() {
            if let RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                diffs, ..
            }) = update
            {
                for diff in diffs {
                    if let VectorDiff::Set { value, .. } = &diff {
                        assert!(
                            !matches!(value.kind, TimelineEventKind::Decrypted(_)),
                            "a subscriber was sent the text"
                        );
                    }
                }
            }
        }
    }

    /// Changed for Dirac: between two rooms of a batch of keys only a few of
    /// the waiting explicit requests are served, so that many of them do not
    /// hold the batch back; the others stay in line for the next turn.
    #[async_test]
    async fn test_only_a_few_waiting_requests_are_served_between_rooms() {
        let room_id = room_id!("!test:localhost");
        let (_alice, bob, _matrix_mock_server, _) = set_up_clients(room_id, true, false).await;
        let event_cache = bob.event_cache().unwrap();

        const WAITING: usize = 5;
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        for _ in 0..WAITING {
            sender
                .send(DecryptionRetryRequest {
                    room_id: room_id.to_owned(),
                    utd_session_ids: BTreeSet::from(["session".to_owned()]),
                    refresh_info_session_ids: BTreeSet::new(),
                })
                .unwrap();
        }

        let mut requests = std::pin::pin!(super::UnboundedReceiverStream::new(receiver));
        let left = |requests: &mut std::pin::Pin<&mut super::UnboundedReceiverStream<_>>| {
            let mut left = 0;
            while let Some(Some(_)) = requests.as_mut().next().now_or_never() {
                left += 1;
            }
            left
        };

        super::serve_waiting_requests(&event_cache.inner, &mut requests).await;
        assert_eq!(left(&mut requests), WAITING - super::REQUESTS_BETWEEN_ROOMS);

        // With none waiting it returns at once.
        super::serve_waiting_requests(&event_cache.inner, &mut requests).await;
        assert_eq!(left(&mut requests), 0);
    }

    #[async_test]
    async fn test_sessions_are_grouped_by_room_in_arrival_order() {
        let first = room_id!("!first:localhost");
        let second = room_id!("!second:localhost");
        let rooms = super::sessions_by_room(
            [(second, "a"), (first, "b"), (second, "c"), (second, "a")].into_iter(),
        );
        assert_eq!(
            rooms,
            vec![
                (second.to_owned(), BTreeSet::from(["a".to_owned(), "c".to_owned()])),
                (first.to_owned(), BTreeSet::from(["b".to_owned()])),
            ]
        );
    }

    #[async_test]
    async fn test_lagging_is_reported_when_collator_capacity_is_exceeded() {
        let room_id = room_id!("!test:localhost");

        let (alice, bob, matrix_mock_server, _) = set_up_clients(room_id, true, false).await;

        // Provide the collator with one key more than it can hold, with a
        // unique room key per event.
        const EVENT_COUNT: usize = RoomKeyCollator::CAPACITY + 1;
        let (events, room_keys) =
            send_encrypted_with_unique_keys(&matrix_mock_server, &alice, room_id, EVENT_COUNT)
                .await;

        let event_cache = bob.event_cache().unwrap();

        let (room_cache, _) = event_cache
            .room(room_id)
            .await
            .expect("We should be able to get to the event cache for a specific room");

        let (_, mut subscriber) = room_cache.subscribe().await.unwrap();
        let mut reports = event_cache.subscribe_to_decryption_reports();

        // Sync the events to Bob before any room key arrives ...
        sync_room(
            &matrix_mock_server,
            &bob,
            JoinedRoomBuilder::new(room_id).add_timeline_bulk(events),
        )
        .await;

        // ... which should all land in the event cache as UTDs.
        assert_appended_as_utds(&mut subscriber, EVENT_COUNT).await;

        // Now deliver all the room keys in a single sync. The OlmMachine
        // persists them in one go and broadcasts them as a single batch, which
        // the collation task flattens and adds to the collator while holding
        // its lock.
        sync_room_keys(&matrix_mock_server, &bob, &room_keys).await;

        // The main task therefore cannot drain the collator part way through,
        // and the collator must evict the oldest key and report the lag, which
        // should surface as a `RedecryptorReport::Lagging`.
        timeout(
            async {
                loop {
                    match reports.next().await {
                        Some(Ok(RedecryptorReport::Lagging)) => break,
                        Some(_) => (),
                        None => panic!("the report stream should not close"),
                    }
                }
            },
            Duration::from_secs(10),
        )
        .await
        .expect("evicting room keys from the collator should produce a `Lagging` report");

        // Despite the eviction, every event should eventually decrypt. All the
        // keys are in the crypto store, and the lag report comes with a
        // retry of every in-memory UTD.
        assert_all_decrypted(&mut subscriber, EVENT_COUNT, Duration::from_secs(10)).await;
    }

    /// Helper method to send an encrypted message to a room, and capture both
    /// the sent event and the to-device message sharing its room key.
    ///
    /// The message must share a new room key: it has to be the first message in
    /// the room, or the first one after the room key was discarded.
    async fn send_encrypted(
        matrix_mock_server: &MatrixMockServer,
        client: &Client,
        room_id: &RoomId,
        event_id: &EventId,
        content: impl MessageLikeEventContent,
    ) -> (Raw<AnySyncTimelineEvent>, Raw<EncryptedToDeviceEvent>) {
        let user_id = client.user_id().unwrap();
        let room = client.get_room(room_id).unwrap();

        let (event_receiver, mock) =
            matrix_mock_server.mock_room_send().ok_with_capture(event_id, user_id);
        // Keep the guards bound until the end of the method, or the mocks are
        // dropped immediately.
        let _send_guard = mock.mock_once().mount_as_scoped().await;
        let (_to_device_guard, room_key) =
            matrix_mock_server.mock_capture_put_to_device(user_id).await;

        room.send(content).await.unwrap();

        let event: Raw<AnySyncTimelineEvent> = event_receiver.await.unwrap();
        let room_key = timeout(room_key, Duration::from_secs(1))
            .await
            .expect("the send should have shared a new room key - did you forget to rotate?");

        (event, room_key)
    }

    /// Helper method to send `count` encrypted messages to a room, discarding
    /// the room key before each send so every event is encrypted with a
    /// unique session.
    async fn send_encrypted_with_unique_keys(
        matrix_mock_server: &MatrixMockServer,
        client: &Client,
        room_id: &RoomId,
        count: usize,
    ) -> (Vec<Raw<AnySyncTimelineEvent>>, Vec<Raw<EncryptedToDeviceEvent>>) {
        let mut events = Vec::with_capacity(count);
        let mut room_keys = Vec::with_capacity(count);

        for i in 0..count {
            client.get_room(room_id).unwrap().discard_room_key().await.unwrap();
            let (event, room_key) = send_encrypted(
                matrix_mock_server,
                client,
                room_id,
                &OwnedEventId::try_from(format!("${i}")).unwrap(),
                RoomMessageEventContent::text_plain("It's a secret to everybody"),
            )
            .await;
            events.push(event);
            room_keys.push(room_key);
        }

        (events, room_keys)
    }

    /// Assert that the next timeline update appends exactly `expected` events,
    /// all of them UTDs. The events may span several appends, one per linked
    /// chunk.
    async fn assert_appended_as_utds(
        subscriber: &mut Subscriber<RoomEventCacheUpdate>,
        expected: usize,
    ) {
        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                subscriber.recv()
        );

        let mut appended = 0;
        for diff in diffs {
            assert_let!(VectorDiff::Append { values } = diff);
            for value in &values {
                assert_matches!(&value.kind, TimelineEventKind::UnableToDecrypt { .. });
            }
            appended += values.len();
        }
        assert_eq!(appended, expected);
    }

    /// Collect timeline updates until `expected` distinct events have been
    /// decrypted. R2D2 may decrypt them one key at a time, or in a single
    /// batch, depending on which of its streams it handles first.
    async fn assert_all_decrypted(
        subscriber: &mut Subscriber<RoomEventCacheUpdate>,
        expected: usize,
        update_timeout: Duration,
    ) {
        let mut decrypted = BTreeSet::new();
        while decrypted.len() < expected {
            assert_let_timeout!(
                update_timeout,
                Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                    subscriber.recv()
            );
            for diff in diffs {
                assert_let!(VectorDiff::Set { index, value } = diff);
                assert_matches!(value.kind, TimelineEventKind::Decrypted { .. });
                decrypted.insert(index);
            }
        }
    }

    /// Bundle `child` as the latest thread event of `root`.
    fn with_bundled_thread(
        root: &Raw<AnySyncTimelineEvent>,
        child: &Raw<AnySyncTimelineEvent>,
    ) -> Raw<AnySyncTimelineEvent> {
        let mut root: serde_json::Value = root.deserialize_as().unwrap();
        root["unsigned"] = json!({
            "m.relations": {
                "m.thread": {
                    "latest_event": child,
                    "count": 1,
                    "current_user_participated": false,
                },
            },
        });
        Raw::new(&root).unwrap().cast_unchecked()
    }

    /// Helper method to sync room keys to a client, in a single sync response.
    async fn sync_room_keys(
        matrix_mock_server: &MatrixMockServer,
        client: &Client,
        room_keys: &[Raw<EncryptedToDeviceEvent>],
    ) {
        matrix_mock_server
            .mock_sync()
            .ok_and_run(client, |builder| {
                for room_key in room_keys {
                    builder.add_to_device_event(room_key.deserialize_as().unwrap());
                }
            })
            .await;
        // Allow the redecryptor some time to retry any UTDs.
        sleep(Duration::from_millis(100)).await;
    }

    /// Helper method to sync a joined room update to a client.
    async fn sync_room(
        matrix_mock_server: &MatrixMockServer,
        client: &Client,
        room: JoinedRoomBuilder,
    ) {
        matrix_mock_server
            .mock_sync()
            .ok_and_run(client, |builder| {
                builder.add_joined_room(room);
            })
            .await;
        // Allow the redecryptor some time to retry any UTDs.
        sleep(Duration::from_millis(200)).await;
    }

    /// Get the cached timeline event kind for a given event ID in a room, if it
    /// exists. Returns `None` if the event is not in the cache.
    async fn get_cached_timeline_event_kind(
        client: &Client,
        room_id: &RoomId,
        event_id: &EventId,
    ) -> Option<TimelineEventKind> {
        client
            .get_room(room_id)
            .unwrap()
            .load_or_fetch_event(event_id, None)
            .await
            .map(|event| event.kind)
            // An error here means the event is not in the cache, so we return `None`.
            .ok()
    }

    /// Helper method to create a thread reply event contents.
    fn make_thread_reply_event_content(
        root_id: &EventId,
        sender: &UserId,
    ) -> RoomMessageEventContent {
        RoomMessageEventContent::text_plain("In the thread").make_for_thread(
            ReplyMetadata::new(
                root_id,
                sender,
                Some(&Thread::plain(root_id.to_owned(), root_id.to_owned())),
            ),
            ReplyWithinThread::No,
            AddMentions::No,
        )
    }

    /// Case 1 (normal): the key arrives first, then the root and the reply as
    /// separate events.
    #[async_test]
    async fn test_thread_reply_in_timeline_after_key() {
        let room_id = room_id!("!test:localhost");
        let root_id = event_id!("$root");
        let reply_id = event_id!("$reply");

        // Alice and Bob are in an encrypted room ...
        let (alice, bob, server, _) = set_up_clients(room_id, true, false).await;
        let alice_id = alice.user_id().unwrap();

        // ... in which Alice sends a message.
        let (root, root_key) = send_encrypted(
            &server,
            &alice,
            room_id,
            root_id,
            RoomMessageEventContent::text_plain("Root"),
        )
        .await;

        // Alice discards the room key ...
        alice.get_room(room_id).unwrap().discard_room_key().await.unwrap();

        // ... then sends a reply in a new thread using a newly generated room
        // key.
        let (reply, reply_key) = send_encrypted(
            &server,
            &alice,
            room_id,
            reply_id,
            make_thread_reply_event_content(root_id, alice_id),
        )
        .await;

        // Bob receives both room keys first, then the root and reply events.
        sync_room_keys(&server, &bob, &[root_key, reply_key]).await;
        sync_room(&server, &bob, JoinedRoomBuilder::new(room_id).add_timeline_bulk([root, reply]))
            .await;

        // Bob should now have both events in his cache, and they should be
        // decrypted.
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, root_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, reply_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );
    }

    /// Case 2: The key arrives first, then the root and bundled reply arrive in
    /// a single sync.
    #[async_test]
    async fn test_bundled_thread_reply_after_key_decryptable_root() {
        let room_id = room_id!("!test:localhost");
        let root_id = event_id!("$root");
        let reply_id = event_id!("$reply");

        // Alice and Bob are in an encrypted room ...
        let (alice, bob, server, _) = set_up_clients(room_id, true, false).await;
        let alice_id = alice.user_id().unwrap();

        // ... in which Alice sends a message.
        let (root, root_key) = send_encrypted(
            &server,
            &alice,
            room_id,
            root_id,
            RoomMessageEventContent::text_plain("Root"),
        )
        .await;

        // Alice discards the room key ...
        alice.get_room(room_id).unwrap().discard_room_key().await.unwrap();

        // ... then sends a reply in a new thread using a newly generated room
        // key.
        let (reply, reply_key) = send_encrypted(
            &server,
            &alice,
            room_id,
            reply_id,
            make_thread_reply_event_content(root_id, alice_id),
        )
        .await;

        // Bob receives both room keys first, then the reply bundled as the
        // latest thread event of the root.
        sync_room_keys(&server, &bob, &[root_key, reply_key]).await;
        sync_room(
            &server,
            &bob,
            // Servers only bundle aggregations into limited timelines, per https://spec.matrix.org/latest/client-server-api/#aggregations-of-child-events
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(with_bundled_thread(&root, &reply))
                .set_timeline_limited()
                .set_timeline_prev_batch("prev_batch"),
        )
        .await;

        // Bob should have both events in his cache, and they should be
        // decrypted.
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, root_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, reply_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );
    }

    /// Case 3: The root key arrives first, then the root and bundled reply
    /// arrive in a single sync, then the reply key arrives.
    #[async_test]
    async fn test_bundled_thread_reply_key_arrives_later() {
        let room_id = room_id!("!test:localhost");
        let root_id = event_id!("$root");
        let reply_id = event_id!("$reply");

        // Alice and Bob are in an encrypted room ...
        let (alice, bob, server, _) = set_up_clients(room_id, true, false).await;
        let alice_id = alice.user_id().unwrap();

        // ... in which Alice sends a message.
        let (root, root_key) = send_encrypted(
            &server,
            &alice,
            room_id,
            root_id,
            RoomMessageEventContent::text_plain("Root"),
        )
        .await;

        // Alice discards the room key ...
        alice.get_room(room_id).unwrap().discard_room_key().await.unwrap();

        // ... then sends a reply in a new thread using a newly generated room
        // key.
        let (reply, reply_key) = send_encrypted(
            &server,
            &alice,
            room_id,
            reply_id,
            make_thread_reply_event_content(root_id, alice_id),
        )
        .await;

        // Bob receives the root key first, then the root and reply events
        // bundled together, but not the reply key.
        sync_room_keys(&server, &bob, &[root_key]).await;
        sync_room(
            &server,
            &bob,
            // Servers only bundle aggregations into limited timelines, per https://spec.matrix.org/latest/client-server-api/#aggregations-of-child-events
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(with_bundled_thread(&root, &reply))
                .set_timeline_limited()
                .set_timeline_prev_batch("prev_batch"),
        )
        .await;

        // Bob should have both events in his cache, but should only be able to
        // decrypt the root.
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, root_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );
        // Bob should also know why the decryption failed, rather than a generic
        // `UnableToDecryptReason::Unknown`.
        assert_let!(
            Some(TimelineEventKind::UnableToDecrypt { utd_info, .. }) =
                get_cached_timeline_event_kind(&bob, room_id, reply_id).await
        );
        assert_matches!(
            utd_info.reason,
            UnableToDecryptReason::MissingMegolmSession { withheld_code: None }
        );

        // Now Bob receives the reply key ...
        sync_room_keys(&server, &bob, &[reply_key]).await;

        // ... and should therefore be able to decrypt the reply as well.
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, reply_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );
    }

    /// Case 4: The reply key arrives first, then the root and bundled reply
    /// arrive in a single sync, then the root key arrives.
    #[async_test]
    async fn test_bundled_thread_reply_root_key_arrives_later() {
        let room_id = room_id!("!test:localhost");
        let root_id = event_id!("$root");
        let reply_id = event_id!("$reply");

        // Alice and Bob are in an encrypted room ...
        let (alice, bob, server, _) = set_up_clients(room_id, true, false).await;
        let alice_id = alice.user_id().unwrap();

        // ... in which Alice sends a message.
        let (root, root_key) = send_encrypted(
            &server,
            &alice,
            room_id,
            root_id,
            RoomMessageEventContent::text_plain("Root"),
        )
        .await;

        // Alice discards the room key ...
        alice.get_room(room_id).unwrap().discard_room_key().await.unwrap();

        // ... then sends a reply in a new thread using a newly generated room
        // key.
        let (reply, reply_key) = send_encrypted(
            &server,
            &alice,
            room_id,
            reply_id,
            make_thread_reply_event_content(root_id, alice_id),
        )
        .await;

        // Bob receives the reply key first, then the root and reply events
        // bundled together, but not the root key.
        sync_room_keys(&server, &bob, &[reply_key]).await;
        sync_room(
            &server,
            &bob,
            // Servers only bundle aggregations into limited timelines, per https://spec.matrix.org/latest/client-server-api/#aggregations-of-child-events
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(with_bundled_thread(&root, &reply))
                .set_timeline_limited()
                .set_timeline_prev_batch("prev_batch"),
        )
        .await;

        // Bob should have both events in his cache. The root stays a UTD, since
        // its room key is still missing, but the reply must be
        // decrypted: it was bundled inside a UTD, so nothing decrypted
        // it on the way in, but Bob does have its room key, and the
        // redecryptor is asked to retry bundled UTDs as soon as they're
        // saved.
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, root_id).await,
            Some(TimelineEventKind::UnableToDecrypt { .. })
        );
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, reply_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );

        // Now Bob receives the root key ...
        sync_room_keys(&server, &bob, &[root_key]).await;

        // ... and should therefore be able to decrypt both the root and the
        // reply.
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, root_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );
        assert_matches!(
            get_cached_timeline_event_kind(&bob, room_id, reply_id).await,
            Some(TimelineEventKind::Decrypted { .. })
        );
    }
}
