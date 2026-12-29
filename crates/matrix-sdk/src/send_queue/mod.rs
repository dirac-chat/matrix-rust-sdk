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

//! A send queue facility to serializing queuing and sending of messages.
//!
//! # [`Room`] send queue
//!
//! Each room gets its own [`RoomSendQueue`], that's available by calling
//! [`Room::send_queue()`]. The first time this method is called, it will spawn
//! a background task that's used to actually send events, in the order they
//! were passed from calls to [`RoomSendQueue::send()`].
//!
//! This queue tries to simplify error management around sending events, using
//! [`RoomSendQueue::send`] or [`RoomSendQueue::send_raw`]: by default, it will retry to send the
//! same event a few times, before automatically disabling itself, and emitting
//! a notification that can be listened to with the global send queue (see
//! paragraph below) or using [`RoomSendQueue::subscribe()`].
//!
//! Requests are sent in the order they were queued. A request that failed with
//! an unrecoverable error is marked as "wedged", and blocks all the requests
//! queued after it (in the same room) from being sent, so events are never sent
//! out of order; the queue resumes when the wedged request is retried (with
//! [`SendHandle::unwedge`]) or removed (with [`SendHandle::abort`]).
//!
//! It is possible to control whether a single room is enabled using
//! [`RoomSendQueue::set_enabled()`].
//!
//! # Global [`SendQueue`] object
//!
//! The [`Client::send_queue()`] method returns an API object allowing to
//! control all the room send queues:
//!
//! - enable/disable them all at once with [`SendQueue::set_enabled()`].
//! - get notifications about send errors with [`SendQueue::subscribe_errors`].
//! - reload all unsent events that had been persisted in storage using
//!   [`SendQueue::respawn_tasks_for_rooms_with_unsent_requests()`]. It is
//!   recommended to call this method during initialization of a client,
//!   otherwise persisted unsent events will only be re-sent after the send
//!   queue for the given room has been reopened for the first time.
//!
//! # Send handle
//!
//! Just after queuing a request to send something, a [`SendHandle`] is
//! returned, allowing manipulating the inflight request.
//!
//! For a send handle for an event, it's possible to edit the event / abort
//! sending it. If it was still in the queue (i.e. not sent yet, or not being
//! sent), then such an action would happen locally (i.e. in the database).
//! Otherwise, it is "too late": the background task may be sending
//! the event already, or has sent it; in that case, the edit/aborting must
//! happen as an actual event materializing this, on the server. To accomplish
//! this, the send queue may send such an event, using the dependency system
//! described below.
//!
//! # Dependency system
//!
//! The send queue includes a simple dependency system, where a
//! [`QueuedRequest`] can have zero or more dependents in the form of
//! [`DependentQueuedRequest`]. A dependent queued request can have at most one
//! depended-upon (parent) queued request.
//!
//! This allows implementing deferred edits/redacts, as hinted to in the
//! previous section.
//!
//! ## Media upload
//!
//! This dependency system also allows uploading medias, since the media's
//! *content* must be uploaded before we send the media *event* that describes
//! it.
//!
//! In the simplest case, that is, a media file and its event must be sent (i.e.
//! no thumbnails):
//!
//! - The file's content is immediately cached in the
//!   [`matrix_sdk_base::event_cache::store::EventCacheStore`], using an MXC ID
//!   that is temporary and designates a local URI without any possible doubt.
//! - An initial media event is created and uses this temporary MXC ID, and
//!   propagated as a local echo for an event.
//! - A [`QueuedRequest`] is pushed to upload the file's media
//!   ([`QueuedRequestKind::MediaUpload`]).
//! - A [`DependentQueuedRequest`] is pushed to finish the upload
//!   ([`DependentQueuedRequestKind::FinishUpload`]).
//!
//! What is expected to happen, if all goes well, is the following:
//!
//! - the media is uploaded to the media homeserver, which returns the final MXC
//!   ID.
//! - when marking the upload request as sent, the MXC ID is injected (as a
//!   [`matrix_sdk_base::store::SentRequestKey`]) into the dependent request
//!   [`DependentQueuedRequestKind::FinishUpload`] created in the last step
//!   above.
//! - next time the send queue handles dependent queries, it'll see this one is
//!   ready to be sent, and it will transform it into an event queued request
//!   ([`QueuedRequestKind::Event`]), with the event created in the local echo
//!   before, updated with the MXC ID returned from the server.
//! - this updated local echo is also propagated as an edit of the local echo to
//!   observers, who get the final version with the final MXC IDs at this point
//!   too.
//! - then the event is sent normally, as any event sent with the send queue.
//!
//! When there is a thumbnail, things behave similarly, with some tweaks:
//!
//! - the thumbnail's content is also stored into the cache store immediately,
//! - the thumbnail is sent first as an [`QueuedRequestKind::MediaUpload`]
//!   request,
//! - the file upload is pushed as a dependent request of kind
//!   [`DependentQueuedRequestKind::UploadFileOrThumbnail`] (this variant keeps
//!   the file's key used to look it up in the cache store).
//! - the media event is then sent as a dependent request as described in the
//!   previous section.
//!
//! What's expected to happen is thus the following:
//!
//! - After the thumbnail has been uploaded, the dependent query will retrieve
//!   the final MXC ID returned by the homeserver for the thumbnail, and store
//!   it into the [`QueuedRequestKind::MediaUpload`]'s `thumbnail_source` field,
//!   allowing to remember the thumbnail MXC ID when it's time to finish the
//!   upload later.
//! - The dependent request is morphed into another
//!   [`QueuedRequestKind::MediaUpload`], for the file itself.
//!
//! The rest of the process is then similar to that of uploading a file without
//! a thumbnail. The only difference is that there's a thumbnail source (MXC ID)
//! remembered and fixed up into the media event, just before sending it.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::IntoFuture,
    str::FromStr as _,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use eyeball::SharedObservable;
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_base::crypto::{OlmError, SessionRecipientCollectionError};
#[cfg(feature = "unstable-msc4274")]
use matrix_sdk_base::store::FinishGalleryItemInfo;
use matrix_sdk_base::{
    RoomState, StoreError,
    cross_process_lock::CrossProcessLockError,
    deserialized_responses::{EncryptionInfo, TimelineEvent},
    event_cache::store::EventCacheStoreError,
    media::{MediaFormat, MediaRequestParameters, store::MediaStoreError},
    store::{
        ChildTransactionId, DependentQueuedRequest, DependentQueuedRequestKind, DynStateStore,
        FinishUploadThumbnailInfo, LocalMediaStatus, QueueWedgeError, QueuedRequest,
        QueuedRequestKind, SentMediaInfo, SentRequestKey, SerializableEventContent,
    },
    task_monitor::BackgroundTaskHandle,
};
use matrix_sdk_common::{boxed_into_future, executor::spawn, locks::Mutex as SyncMutex};
use mime::Mime;
#[cfg(feature = "unstable-msc4354")]
use ruma::events::sticky::StickyDurationMs;
use ruma::{
    EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, OwnedTransactionId, RoomId,
    TransactionId, UInt, UserId,
    api::error::ErrorKind,
    events::{
        AnyMessageLikeEventContent, Mentions, MessageLikeEventContent as _, TimelineEventType,
        reaction::ReactionEventContent,
        relation::Annotation,
        room::{
            MediaSource,
            message::{FormattedBody, MessageType, RoomMessageEventContent},
        },
    },
    serde::Raw,
    time::Instant,
};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard, broadcast, oneshot};
use tracing::{debug, error, info, instrument, trace, warn};

#[cfg(feature = "unstable-msc4354")]
use crate::utils::sticky_duration_ms;
use crate::{
    Client, Media, Room, SessionChange, TransmissionProgress,
    client::WeakClient,
    config::RequestConfig,
    room::{WeakRoom, edit::EditedContent},
    sync::RoomUpdates,
};

mod progress;
mod taken_back;
mod upload;

pub use progress::AbstractProgress;
use taken_back::{Brought, TakenBack};

/// How long to wait before retrying, when loading the next request to send
/// failed against the state store.
const STORE_ERROR_BACKOFF: Duration = Duration::from_millis(250);

/// Changed for Dirac: how long the homeserver is given to accept an event;
/// a dead homeserver is still found out, and the send tried again.
pub const EVENT_SEND_TIMEOUT: Duration = Duration::from_secs(120);

/// A client-wide send queue, for all the rooms known by a client.
pub struct SendQueue {
    client: Client,
}

#[cfg(not(tarpaulin_include))]
impl std::fmt::Debug for SendQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendQueue").finish_non_exhaustive()
    }
}

impl SendQueue {
    pub(super) fn new(client: Client) -> Self {
        Self { client }
    }

    /// Reload all the rooms which had unsent requests, and respawn tasks for
    /// those rooms.
    pub async fn respawn_tasks_for_rooms_with_unsent_requests(&self) {
        if !self.is_enabled() {
            return;
        }

        let room_ids =
            self.client.state_store().load_rooms_with_unsent_requests().await.unwrap_or_else(
                |err| {
                    warn!("error when loading rooms with unsent requests: {err}");
                    Vec::new()
                },
            );

        // Getting the [`RoomSendQueue`] is sufficient to spawn the task if
        // needs be.
        for room_id in room_ids {
            if let Some(room) = self.client.get_room(&room_id) {
                let _ = self.for_room(room);
            }
        }
    }

    /// Added for Dirac: takes in what the user took back in an earlier run, for
    /// the first sync to find it. Not for a client that shares the queue but
    /// has a store of its own ([`Client::notification_client`]).
    async fn recall_taken_back(&self) {
        let _ = self.data().recalled_by.set(self.client.downgrade());
        let taken_back = &self.data().taken_back;
        taken_back.read(self.client.state_store()).await;
        for room_id in taken_back.rooms() {
            // One that is not known yet is, once a sync tells of it.
            let room = self.client.get_room(&room_id);
            if room.is_some_and(|room| room.state() != RoomState::Joined) {
                taken_back.forget_room(&room_id);
            }
        }
        taken_back.save(self.client.state_store()).await;
    }

    /// Added for Dirac: the queue of a room in which the user took something
    /// back that may still come.
    fn with_taken_back(&self, room_id: &RoomId) -> Option<RoomSendQueue> {
        let data = self.data();
        if !data.taken_back.has_any(room_id) {
            return None;
        }
        if let Some(queue) = data.rooms.read().unwrap().get(room_id) {
            return Some(queue.clone());
        }
        // Not of this client, which can have another store.
        let client = data.recalled_by.get()?.get()?;
        let room = client.get_room(room_id)?;
        Some(client.send_queue().for_room(room))
    }

    /// Watches for the session getting a working access token again and
    /// unwedges the requests that were wedged because it didn't have one.
    async fn session_change_task(client: WeakClient) {
        let Some(strong_client) = client.get() else { return };
        let mut session_changes = strong_client.subscribe_to_session_changes();
        // Don't keep the client alive just by listening.
        drop(strong_client);

        loop {
            match session_changes.recv().await {
                Ok(SessionChange::TokensRefreshed) => {
                    let Some(client) = client.get() else { break };
                    client.send_queue().unwedge_requests_with_expired_token().await;
                }

                Ok(SessionChange::UnknownToken(_)) => {}

                // A missed `TokensRefreshed` would leave requests wedged for good, while
                // a spurious unwedge only costs a retry that gets wedged again.
                Err(broadcast::error::RecvError::Lagged(num)) => {
                    warn!(num, "missed some session changes, unwedging just in case");
                    let Some(client) = client.get() else { break };
                    client.send_queue().unwedge_requests_with_expired_token().await;
                }

                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    /// Unwedge every request that was wedged because the access token had been
    /// rejected, in every room that has unsent requests.
    async fn unwedge_requests_with_expired_token(&self) {
        let room_ids = match self.client.state_store().load_rooms_with_unsent_requests().await {
            Ok(room_ids) => room_ids,
            Err(err) => {
                warn!("error when loading rooms with unsent requests: {err}");
                return;
            }
        };

        for room_id in room_ids {
            let Some(room) = self.client.get_room(&room_id) else { continue };
            self.for_room(room).unwedge_requests_with_expired_token().await;
        }
    }

    /// Tiny helper to get the send queue's global context from the [`Client`].
    #[inline(always)]
    fn data(&self) -> &SendQueueData {
        &self.client.inner.send_queue_data
    }

    /// Get or create a new send queue for a given room, and insert it into our
    /// memoized rooms mapping.
    pub(crate) fn for_room(&self, room: Room) -> RoomSendQueue {
        let data = self.data();

        data.session_change_task.get_or_init(|| {
            let client = self.client.downgrade();
            self.client
                .task_monitor()
                .spawn_infinite_task("send_queue_session_change", Self::session_change_task(client))
                .abort_on_drop()
        });

        let mut map = data.rooms.write().unwrap();

        let room_id = room.room_id();
        if let Some(room_q) = map.get(room_id).cloned() {
            return room_q;
        }

        let owned_room_id = room_id.to_owned();
        let room_q = RoomSendQueue::new(
            self.is_enabled(),
            data.global_update_sender.clone(),
            data.error_sender.clone(),
            data.is_dropping.clone(),
            &self.client,
            owned_room_id.clone(),
            data.report_media_upload_progress.clone(),
            data.taken_back.clone(),
        );

        map.insert(owned_room_id, room_q.clone());

        room_q
    }

    /// Added for Dirac: see [`RoomSendQueue::take_out_deleted`] and
    /// [`RoomSendQueue::note_arrived`]. For a sync's updates, before anything
    /// else sees them. The queues of what arrived go on once the returned
    /// value is dropped, for which the event cache has to hold the updates.
    pub(crate) async fn take_out_deleted(&self, updates: &mut RoomUpdates) -> GoOn {
        let mut go_on = GoOn(Vec::new());
        let Some(own_user) = self.client.user_id() else { return go_on };
        {
            let rooms = self.data().rooms.read().unwrap();
            for (room_id, update) in &updates.joined {
                if let Some(queue) = rooms.get(room_id)
                    && queue.note_arrived(own_user, &update.timeline.events)
                {
                    go_on.0.push(queue.inner.notifier.clone());
                }
            }
        }
        let taken_back = &self.data().taken_back;
        for room_id in taken_back.rooms() {
            let joined = updates.joined.get_mut(&room_id);
            if joined.is_none() && !updates.left.contains_key(&room_id) {
                continue;
            }
            let Some(queue) = self.with_taken_back(&room_id) else { continue };
            if let Some(update) = joined {
                queue.take_out_deleted(own_user, &mut update.timeline.events).await;
            } else {
                taken_back.forget_room(&room_id);
                queue.save_taken_back().await;
            }
        }
        go_on
    }

    /// Added for Dirac: the same for events of a room that were asked for, which
    /// can be some that a sync with a gap did not bring. It ends also when
    /// nobody waits for it any more: an event is redacted by whoever finds it
    /// first, and by nobody else.
    ///
    /// Not for [`Room::event`]: the queue asks for an edit's event through it
    /// while it holds the lock that this waits for.
    pub(crate) async fn take_out_of_page(
        &self,
        room_id: &RoomId,
        mut events: Vec<TimelineEvent>,
    ) -> Vec<TimelineEvent> {
        let queue = self.with_taken_back(room_id);
        let (Some(queue), Some(own_user)) = (queue, self.client.user_id()) else { return events };
        let own_user = own_user.to_owned();
        let taken_out = spawn(async move {
            queue.take_out_deleted(&own_user, &mut events).await;
            events
        });
        match taken_out.await {
            Ok(events) => events,
            // The runtime is shutting down.
            Err(err) if err.is_cancelled() => std::future::pending().await,
            Err(err) => panic!("taking out what was taken back panicked: {err}"),
        }
    }

    /// Enable or disable the send queue for the entire client, i.e. all rooms.
    ///
    /// If we're disabling the queue, and requests were being sent, they're not
    /// aborted, and will continue until a status resolves (error responses will
    /// keep the events in the buffer of events to send later). The disablement
    /// will happen before the next request is sent.
    ///
    /// This may wake up background tasks and resume sending of requests in the
    /// background.
    pub async fn set_enabled(&self, enabled: bool) {
        debug!(?enabled, "setting global send queue enablement");

        self.data().globally_enabled.store(enabled, Ordering::SeqCst);
        self.recall_taken_back().await;

        // Wake up individual rooms we already know about.
        for room in self.data().rooms.read().unwrap().values() {
            room.set_enabled(enabled);
        }

        // Reload some extra rooms that might not have been awaken yet, but
        // could have requests from previous sessions.
        self.respawn_tasks_for_rooms_with_unsent_requests().await;
    }

    /// Disables the send queue and deletes everything it holds, in every room:
    /// the requests, the requests that depend on them, and the files of the
    /// uploads, including those of uploads whose request was never saved and
    /// those uploaded for an event that isn't sent yet.
    ///
    /// An upload in flight is cancelled. An event in flight can't be called
    /// back and goes out; nothing that depends on it does.
    ///
    /// The queue stays disabled. The caller makes sure nothing is queued
    /// meanwhile, and nothing enables a room's queue again, if it wants an
    /// empty queue afterwards.
    ///
    /// Returns how many requests and dependent requests were deleted. When
    /// something can't be deleted, the rest still is, and the first failure
    /// is returned.
    pub async fn clear(&self) -> Result<usize, RoomSendQueueStorageError> {
        self.data().globally_enabled.store(false, Ordering::SeqCst);

        let room_queues: Vec<RoomSendQueue> =
            self.data().rooms.read().unwrap().values().cloned().collect();
        for room_queue in &room_queues {
            room_queue.set_enabled(false);
        }

        let store = self.client.state_store();
        let mut room_ids = store.load_rooms_with_unsent_requests().await?;
        for room_queue in &room_queues {
            let room_id = &room_queue.inner.queue.room_id;
            if !room_ids.contains(room_id) {
                room_ids.push(room_id.clone());
            }
        }

        // A failure in one room, or with one file, doesn't stop the rest from
        // being deleted: the first one is returned at the end.
        let mut removed = 0;
        let mut first_error = None;
        for room_id in room_ids {
            // Hold the room's lock, so that the room's sending task can't
            // start a request or promote dependent requests meanwhile.
            let room_queue = room_queues.iter().find(|q| q.inner.queue.room_id == room_id);
            let mut guard = match room_queue {
                Some(room_queue) => Some(room_queue.inner.queue.store.lock().await),
                None => None,
            };
            if let Some(guard) = guard.as_mut()
                && guard.being_sent.as_ref().is_some_and(|info| info.cancel_upload.is_some())
            {
                // An upload is stopped. An event can't be called back: the
                // sending task marks it as sent.
                if guard.being_sent.take().is_some_and(BeingSentInfo::cancel_upload) {
                    trace!(%room_id, "cancelled an upload in flight");
                }
            }

            match self.clear_room(&room_id).await {
                Ok(count) => removed += count,
                Err(error) => {
                    warn!(%room_id, "couldn't delete everything the send queue held: {error}");
                    first_error.get_or_insert(error);
                }
            }

            if let Some(room_queue) = room_queue {
                room_queue.inner.queue.thumbnail_file_sizes.lock().clear();
            }
            drop(guard);
        }

        // The files of uploads that aren't done are kept out of the media
        // retention policy until they are uploaded: they are the only ones
        // kept that way.
        let pinned: Result<(), RoomSendQueueStorageError> =
            match self.client.media_store().lock().await {
                Ok(media_store) => {
                    media_store.remove_pinned_media_content().await.map_err(Into::into)
                }
                Err(error) => Err(error.into()),
            };
        if let Err(error) = pinned {
            warn!("couldn't delete the files of unfinished uploads: {error}");
            first_error.get_or_insert(error);
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(removed),
        }
    }

    /// Deletes the requests and dependent requests of one room, with the files
    /// they name, going on past a failure, and returns how many were deleted,
    /// or the first failure.
    async fn clear_room(&self, room_id: &RoomId) -> Result<usize, RoomSendQueueStorageError> {
        let store = self.client.state_store();
        let mut removed = 0;
        let mut first_error = None;
        let mut keep = |result: Result<(), RoomSendQueueStorageError>| {
            if let Err(error) = result {
                warn!(%room_id, "couldn't delete a queued request or its files: {error}");
                first_error.get_or_insert(error);
            }
        };

        match store.load_send_queue_requests(room_id).await {
            Ok(requests) => {
                for request in requests {
                    if let QueuedRequestKind::Event { content, .. } = &request.kind {
                        keep(self.remove_uploaded_media(content).await);
                    }
                    match store.remove_send_queue_request(room_id, &request.transaction_id).await {
                        Ok(true) => removed += 1,
                        Ok(false) => {}
                        Err(error) => keep(Err(error.into())),
                    }
                }
            }
            Err(error) => keep(Err(error.into())),
        }

        match store.load_dependent_queued_requests(room_id).await {
            Ok(dependents) => {
                for dependent in dependents {
                    // Once an upload is done, its file is no longer kept out
                    // of the retention policy, and is cached under the MXC URI
                    // it got: the dependent request is what names it until
                    // the event is queued.
                    keep(self.remove_media(dependent_media_sources(&dependent)).await);
                    match store
                        .remove_dependent_queued_request(room_id, &dependent.own_transaction_id)
                        .await
                    {
                        Ok(true) => removed += 1,
                        Ok(false) => {}
                        Err(error) => keep(Err(error.into())),
                    }
                }
            }
            Err(error) => keep(Err(error.into())),
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(removed),
        }
    }

    /// Removes the cached copies of the files an event refers to, which were
    /// uploaded for it.
    async fn remove_uploaded_media(
        &self,
        content: &SerializableEventContent,
    ) -> Result<(), RoomSendQueueStorageError> {
        let Ok(AnyMessageLikeEventContent::RoomMessage(message)) = content.deserialize() else {
            return Ok(());
        };
        self.remove_media(message_media_sources(&message)).await
    }

    /// Removes the cached copies of files, in every format.
    async fn remove_media(
        &self,
        sources: Vec<MediaSource>,
    ) -> Result<(), RoomSendQueueStorageError> {
        if sources.is_empty() {
            return Ok(());
        }
        let media_store = self.client.media_store().lock().await?;
        let mut first_error = None;
        for source in sources {
            let uri = match &source {
                MediaSource::Plain(uri) => uri.clone(),
                MediaSource::Encrypted(file) => file.url.clone(),
            };
            let removed = match media_store
                .remove_media_content(&MediaRequestParameters { source, format: MediaFormat::File })
                .await
            {
                Ok(()) => media_store.remove_media_content_for_uri(&uri).await,
                Err(error) => Err(error),
            };
            if let Err(error) = removed {
                warn!(%uri, "couldn't delete a cached file: {error}");
                first_error.get_or_insert(error);
            }
        }
        match first_error {
            Some(error) => Err(error.into()),
            None => Ok(()),
        }
    }

    /// Returns whether the send queue is enabled, at a client-wide granularity.
    pub fn is_enabled(&self) -> bool {
        self.data().globally_enabled.load(Ordering::SeqCst)
    }

    /// Enable or disable progress reporting for media uploads.
    pub fn enable_upload_progress(&self, enabled: bool) {
        self.data().report_media_upload_progress.store(enabled, Ordering::SeqCst);
    }

    /// Subscribe to all updates for all rooms.
    ///
    /// Use [`RoomSendQueue::subscribe`] to subscribe to update for a
    /// _specific room_.
    pub fn subscribe(&self) -> broadcast::Receiver<SendQueueUpdate> {
        self.data().global_update_sender.subscribe()
    }

    /// Dirac, for tests: the next `count` reads of the rooms with unsent
    /// requests fail as the store failing would ([`Self::local_echoes`],
    /// [`Self::waiting_redactions`]).
    #[cfg(any(test, feature = "testing"))]
    pub fn fail_next_reads(&self, count: usize) {
        self.data().failing_reads.store(count, Ordering::SeqCst);
    }

    /// Dirac: the rooms with unsent requests, as the store has them.
    async fn rooms_with_unsent_requests(&self) -> Result<Vec<OwnedRoomId>, RoomSendQueueError> {
        #[cfg(any(test, feature = "testing"))]
        {
            let failing = &self.data().failing_reads;
            let mut left = failing.load(Ordering::SeqCst);
            while left > 0 {
                match failing.compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => {
                        return Err(RoomSendQueueStorageError::StateStoreError(
                            StoreError::Backend("failed on purpose by a test".into()),
                        )
                        .into());
                    }
                    Err(now) => left = now,
                }
            }
        }
        Ok(self
            .client
            .state_store()
            .load_rooms_with_unsent_requests()
            .await
            .map_err(RoomSendQueueStorageError::StateStoreError)?)
    }

    /// Get local echoes from all room send queues.
    ///
    /// Changed for Dirac: a failure to read which rooms have requests is an
    /// error, not an empty list, so that a caller never takes "unknown" for
    /// "none".
    pub async fn local_echoes(
        &self,
    ) -> Result<BTreeMap<OwnedRoomId, Vec<LocalEcho>>, RoomSendQueueError> {
        let room_ids = self.rooms_with_unsent_requests().await?;

        let mut local_echoes: BTreeMap<OwnedRoomId, Vec<LocalEcho>> = BTreeMap::new();

        for room_id in room_ids {
            if let Some(room) = self.client.get_room(&room_id) {
                let queue = self.for_room(room);
                local_echoes
                    .insert(room_id.to_owned(), queue.inner.queue.local_echoes(&queue).await?);
            }
        }

        Ok(local_echoes)
    }

    /// Dirac: every redaction the queue holds, queued itself or waiting for
    /// the event it redacts to be sent (a dependent request). What it
    /// redacts is named once known: a dependent one names its parent's event
    /// once the parent was sent, and nothing before. A failure to read is an
    /// error, never an empty list.
    pub async fn waiting_redactions(&self) -> Result<Vec<WaitingRedaction>, RoomSendQueueError> {
        let store = self.client.state_store();
        let room_ids = self.rooms_with_unsent_requests().await?;
        let mut waiting = Vec::new();
        for room_id in room_ids {
            for queued in store
                .load_send_queue_requests(&room_id)
                .await
                .map_err(RoomSendQueueStorageError::StateStoreError)?
            {
                if let QueuedRequestKind::Redaction { redacts, .. } = queued.kind {
                    waiting.push(WaitingRedaction {
                        room_id: room_id.clone(),
                        transaction_id: queued.transaction_id,
                        redacts: Some(redacts),
                    });
                }
            }
            for dependent in store
                .load_dependent_queued_requests(&room_id)
                .await
                .map_err(RoomSendQueueStorageError::StateStoreError)?
            {
                if let DependentQueuedRequestKind::RedactEventWithReason { .. } = dependent.kind {
                    let redacts = match dependent.parent_key {
                        Some(SentRequestKey::Event { event_id, .. }) => Some(event_id),
                        _ => None,
                    };
                    waiting.push(WaitingRedaction {
                        room_id: room_id.clone(),
                        transaction_id: dependent.own_transaction_id.into(),
                        redacts,
                    });
                }
            }
        }
        Ok(waiting)
    }

    /// A subscriber to the enablement status (enabled or disabled) of the send
    /// queue, along with useful errors.
    pub fn subscribe_errors(&self) -> broadcast::Receiver<SendQueueRoomError> {
        self.data().error_sender.subscribe()
    }
}

/// Dirac: a redaction the send queue holds ([`SendQueue::waiting_redactions`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingRedaction {
    /// Its room.
    pub room_id: OwnedRoomId,
    /// Its transaction ID, under which it is sent.
    pub transaction_id: OwnedTransactionId,
    /// What it redacts, once known.
    pub redacts: Option<OwnedEventId>,
}

/// Metadata about a thumbnail needed when pushing media uploads to the send
/// queue.
#[derive(Clone, Debug)]
struct QueueThumbnailInfo {
    /// Metadata about the thumbnail needed when finishing a media upload.
    finish_upload_thumbnail_info: FinishUploadThumbnailInfo,

    /// The parameters for the request to retrieve the thumbnail data.
    media_request_parameters: MediaRequestParameters,

    /// The thumbnail's mime type.
    content_type: Mime,

    /// The thumbnail's file size in bytes.
    file_size: usize,
}

/// A specific room's send queue ran into an error.
#[derive(Clone, Debug)]
pub struct SendQueueRoomError {
    /// For which room is the send queue failing?
    pub room_id: OwnedRoomId,

    /// The error the room has ran into, when trying to send a request.
    pub error: Arc<crate::Error>,

    /// Whether the error is considered recoverable or not.
    ///
    /// An error that's recoverable will disable the room's send queue, while an
    /// unrecoverable error will be parked, until it's retried or aborted.
    pub is_recoverable: bool,
}

impl Client {
    /// Returns a [`SendQueue`] that handles sending, retrying and not
    /// forgetting about requests that are to be sent.
    pub fn send_queue(&self) -> SendQueue {
        SendQueue::new(self.clone())
    }
}

/// Changed for Dirac: an edit of an event that was being sent, saved as a
/// request of its own once the event was sent: its transaction ID, its
/// content and when it was made.
type PromotedEdit = (OwnedTransactionId, SerializableEventContent, MilliSecondsSinceUnixEpoch);

pub(super) struct SendQueueData {
    /// Mapping of room to their unique send queue.
    rooms: RwLock<BTreeMap<OwnedRoomId, RoomSendQueue>>,

    /// Is the whole mechanism enabled or disabled?
    ///
    /// This is only kept in memory to initialize new room queues with an
    /// initial enablement state.
    globally_enabled: AtomicBool,

    /// Global sender to send [`SendQueueUpdate`].
    ///
    /// See [`SendQueue::subscribe`].
    global_update_sender: broadcast::Sender<SendQueueUpdate>,

    /// Global error updates for the send queue.
    error_sender: broadcast::Sender<SendQueueRoomError>,

    /// Are we currently dropping the Client?
    is_dropping: Arc<AtomicBool>,

    /// Will media upload progress be reported via send queue updates?
    report_media_upload_progress: Arc<AtomicBool>,

    /// Added for Dirac: what the user took back while it may have arrived.
    taken_back: Arc<TakenBack>,

    /// Added for Dirac: the client whose store has that list.
    recalled_by: OnceLock<WeakClient>,

    /// Task watching for the session getting a working access token again.
    session_change_task: OnceLock<BackgroundTaskHandle>,

    /// Dirac, for tests: how many of the next reads of the rooms with
    /// unsent requests fail ([`SendQueue::fail_next_reads`]).
    #[cfg(any(test, feature = "testing"))]
    failing_reads: std::sync::atomic::AtomicUsize,
}

impl SendQueueData {
    /// Create the data for a send queue, in the given enabled state.
    pub fn new(globally_enabled: bool) -> Self {
        let (global_update_sender, _) = broadcast::channel(32);
        let (error_sender, _) = broadcast::channel(32);

        Self {
            rooms: Default::default(),
            globally_enabled: AtomicBool::new(globally_enabled),
            global_update_sender,
            error_sender,
            is_dropping: Arc::new(false.into()),
            report_media_upload_progress: Arc::new(false.into()),
            taken_back: Default::default(),
            recalled_by: OnceLock::new(),
            session_change_task: OnceLock::new(),
            #[cfg(any(test, feature = "testing"))]
            failing_reads: Default::default(),
        }
    }
}

impl Drop for SendQueueData {
    fn drop(&mut self) {
        // Mark the whole send queue as shutting down, then wake up all the room
        // queues so they're stopped too.
        debug!("globally dropping the send queue");
        self.is_dropping.store(true, Ordering::SeqCst);

        let rooms = self.rooms.read().unwrap();
        for room in rooms.values() {
            room.inner.notifier.notify_one();
        }
    }
}

impl Room {
    /// Returns the [`RoomSendQueue`] for this specific room.
    pub fn send_queue(&self) -> RoomSendQueue {
        self.client.send_queue().for_room(self.clone())
    }
}

/// A per-room send queue.
///
/// This is cheap to clone.
#[derive(Clone)]
pub struct RoomSendQueue {
    inner: Arc<RoomSendQueueInner>,
}

#[cfg(not(tarpaulin_include))]
impl std::fmt::Debug for RoomSendQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomSendQueue").finish_non_exhaustive()
    }
}

impl RoomSendQueue {
    fn new(
        globally_enabled: bool,
        global_update_sender: broadcast::Sender<SendQueueUpdate>,
        global_error_sender: broadcast::Sender<SendQueueRoomError>,
        is_dropping: Arc<AtomicBool>,
        client: &Client,
        room_id: OwnedRoomId,
        report_media_upload_progress: Arc<AtomicBool>,
        taken_back: Arc<TakenBack>,
    ) -> Self {
        let (update_sender, _) = broadcast::channel(32);

        let queue = QueueStorage::new(client.downgrade(), room_id.clone(), taken_back);
        let notifier = Arc::new(Notify::new());

        let weak_room = WeakRoom::new(client.downgrade(), room_id);
        let locally_enabled = Arc::new(AtomicBool::new(globally_enabled));

        let task = client.task_monitor().spawn_infinite_task(
            "send_queue",
            Self::sending_task(
                weak_room.clone(),
                queue.clone(),
                notifier.clone(),
                global_update_sender.clone(),
                update_sender.clone(),
                locally_enabled.clone(),
                global_error_sender,
                is_dropping,
                report_media_upload_progress,
            ),
        );

        Self {
            inner: Arc::new(RoomSendQueueInner {
                room: weak_room,
                global_update_sender,
                update_sender,
                _task: task,
                queue,
                notifier,
                locally_enabled,
            }),
        }
    }

    /// Queues a raw event for sending it to this room.
    ///
    /// This immediately returns, and will push the event to be sent into a
    /// queue, handled in the background.
    ///
    /// Callers are expected to consume [`RoomSendQueueUpdate`] via calling the
    /// [`Self::subscribe()`] method to get updates about the sending of that
    /// event.
    ///
    /// By default, if sending failed on the first attempt, it will be retried a
    /// few times. If sending failed after those retries, the entire client's
    /// sending queue will be disabled, and it will need to be manually
    /// re-enabled by the caller (e.g. after network is back, or when something
    /// has been done about the faulty requests).
    pub fn send_raw(
        &self,
        content: Raw<AnyMessageLikeEventContent>,
        event_type: String,
    ) -> SendRawEvent<'_> {
        SendRawEvent {
            queue: self,
            content: SerializableEventContent::from_raw(content, event_type),
            #[cfg(feature = "unstable-msc4354")]
            sticky_duration: None,
            transaction_id: None,
            local_media: LocalMediaStatus::NotUploaded,
        }
    }

    /// Queues an already serialized event for sending it to this room.
    async fn send_serialized(
        &self,
        content: SerializableEventContent,
        extra_content: Option<serde_json::Map<String, serde_json::Value>>,
        #[cfg(feature = "unstable-msc4354")] sticky_duration: Option<StickyDurationMs>,
        transaction_id: Option<OwnedTransactionId>,
        local_media: LocalMediaStatus,
    ) -> Result<SendHandle, RoomSendQueueError> {
        let Some(room) = self.inner.room.get() else {
            return Err(RoomSendQueueError::RoomDisappeared);
        };
        if room.state() != RoomState::Joined {
            return Err(RoomSendQueueError::RoomNotJoined);
        }

        // Merge before queueing: a request that can't be merged would be stored
        // and then fail on every send.
        let serialized_event = upload::merge_extra_content(content.clone(), extra_content.clone())?;

        let request = QueuedRequestKind::Event {
            content,
            extra_content,
            #[cfg(feature = "unstable-msc4354")]
            sticky_duration,
            local_media,
        };

        let created_at = MilliSecondsSinceUnixEpoch::now();
        let transaction_id = self.inner.queue.push(request, created_at, transaction_id).await?;
        trace!(%transaction_id, "manager sends a raw event to the background task");

        self.inner.notifier.notify_one();
        // Changed for Dirac: a homeserver that was away is asked now if it is
        // back.
        room.client().want_sync();

        let send_handle = SendHandle {
            room: self.clone(),
            transaction_id: transaction_id.clone(),
            media_handles: vec![],
            created_at,
        };

        self.send_update(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
            transaction_id,
            content: LocalEchoContent::Event {
                serialized_event,
                send_handle: send_handle.clone(),
                send_error: None,
            },
        }));

        Ok(send_handle)
    }

    /// Queues an event for sending it to this room.
    ///
    /// This immediately returns, and will push the event to be sent into a
    /// queue, handled in the background.
    ///
    /// Callers are expected to consume [`RoomSendQueueUpdate`] via calling the
    /// [`Self::subscribe()`] method to get updates about the sending of that
    /// event.
    ///
    /// By default, if sending failed on the first attempt, it will be retried a
    /// few times. If sending failed after those retries, the entire client's
    /// sending queue will be disabled, and it will need to be manually
    /// re-enabled by the caller (e.g. after network is back, or when something
    /// has been done about the faulty requests).
    pub fn send(&self, content: AnyMessageLikeEventContent) -> SendEvent<'_> {
        SendEvent {
            queue: self,
            content,
            extra_content: None,
            #[cfg(feature = "unstable-msc4354")]
            sticky_duration: None,
        }
    }

    /// Added for Dirac: notes which of the events the homeserver may have it
    /// does have, by a sync's timeline: one that was refused since counts as
    /// sent, and what waits for it follows once the queue is woken. Returns
    /// whether there is one.
    fn note_arrived(&self, own_user: &UserId, events: &[TimelineEvent]) -> bool {
        let mut arrived = false;
        let mut tried = self.inner.queue.tried.lock();
        if tried.is_empty() {
            return false;
        }
        for event in events {
            if let Some(event_id) = event.event_id()
                && let Some(transaction_id) = sent_as(own_user, event)
                && let Some(known) = tried.get_mut(&transaction_id)
            {
                *known = Some(event_id.to_owned());
                arrived = true;
            }
        }
        arrived
    }

    /// Added for Dirac: takes the events out of a sync's timeline that the
    /// user deleted here while the homeserver may have had them, and redacts
    /// them there. They are told by the transaction ID that the homeserver
    /// gives back with an event of this device.
    ///
    /// One whose redaction cannot be queued stays, so that the user can delete
    /// it again.
    async fn take_out_deleted(&self, own_user: &UserId, events: &mut Vec<TimelineEvent>) {
        let mut kept = Vec::with_capacity(events.len());
        let mut changed = false;
        for event in events.drain(..) {
            let came_back = sent_as(own_user, &event).zip(event.event_id());
            let Some((transaction_id, event_id)) = came_back else {
                kept.push(event);
                continue;
            };
            let taken_back = &self.inner.queue.taken_back;
            let room_id = &self.inner.queue.room_id;
            let reason = match taken_back.brought(room_id, &transaction_id) {
                Brought::Keep => {
                    kept.push(event);
                    continue;
                }
                Brought::Hide => continue,
                Brought::Redact(reason) => reason,
            };
            changed = true;
            if is_redacted(&event) || self.inner.queue.is_redacting(&event_id).await {
                // By this device before it closed, or by another.
                continue;
            }
            if let Err(err) = self.redact(event_id.to_owned(), reason.as_deref()).await {
                warn!(%transaction_id, "couldn't redact an event deleted before it came back: {err}");
                taken_back.forget(room_id, &transaction_id);
                kept.push(event);
            }
        }
        if changed {
            self.save_taken_back().await;
        }
        *events = kept;
    }

    /// Added for Dirac: stores what the user took back, if that changed.
    async fn save_taken_back(&self) {
        if let Some(room) = self.inner.room.get() {
            self.inner.queue.taken_back.save(room.client().state_store()).await;
        }
    }

    /// Queues a redaction of another event for sending it to this room.
    ///
    /// This immediately returns, and will push the redaction to be sent into a
    /// queue, handled in the background.
    ///
    /// Callers are expected to consume [`RoomSendQueueUpdate`] via calling the
    /// [`Self::subscribe()`] method to get updates about the sending of that
    /// redaction.
    ///
    /// By default, if sending failed on the first attempt, it will be retried a
    /// few times. If sending failed after those retries, the entire client's
    /// sending queue will be disabled, and it will need to be manually
    /// re-enabled by the caller (e.g. after network is back, or when something
    /// has been done about the faulty requests).
    pub async fn redact(
        &self,
        redacts: OwnedEventId,
        reason: Option<&str>,
    ) -> Result<SendHandle, RoomSendQueueError> {
        let Some(room) = self.inner.room.get() else {
            return Err(RoomSendQueueError::RoomDisappeared);
        };
        if room.state() != RoomState::Joined {
            return Err(RoomSendQueueError::RoomNotJoined);
        }

        let request = QueuedRequestKind::Redaction {
            redacts: redacts.clone(),
            reason: reason.map(str::to_owned),
        };

        let created_at = MilliSecondsSinceUnixEpoch::now();
        let transaction_id = self.inner.queue.push(request, created_at, None).await?;
        trace!(%transaction_id, "manager sends a redaction event to the background task");

        self.inner.notifier.notify_one();
        // Changed for Dirac: as for an event.
        room.client().want_sync();

        let send_handle = SendHandle {
            room: self.clone(),
            transaction_id: transaction_id.clone(),
            media_handles: vec![],
            created_at,
        };

        self.send_update(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
            transaction_id,
            content: LocalEchoContent::Redaction {
                redacts,
                reason: reason.map(str::to_owned),
                send_handle: send_handle.clone(),
                send_error: None,
            },
        }));

        Ok(send_handle)
    }

    /// Returns the current local requests as well as a receiver to listen to
    /// the send queue updates, as defined in [`RoomSendQueueUpdate`].
    ///
    /// Use [`SendQueue::subscribe`] to subscribe to update for _all rooms_ with
    /// a single receiver.
    pub async fn subscribe(
        &self,
    ) -> Result<(Vec<LocalEcho>, broadcast::Receiver<RoomSendQueueUpdate>), RoomSendQueueError>
    {
        let local_echoes = self.inner.queue.local_echoes(self).await?;

        Ok((local_echoes, self.inner.update_sender.subscribe()))
    }

    /// A task that must be spawned in the async runtime, running in the
    /// background for each room that has a send queue.
    ///
    /// It only progresses forward: nothing can be cancelled at any point, which
    /// makes the implementation not overly complicated to follow.
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all, fields(room_id = %room.room_id()))]
    async fn sending_task(
        room: WeakRoom,
        queue: QueueStorage,
        notifier: Arc<Notify>,
        global_update_sender: broadcast::Sender<SendQueueUpdate>,
        update_sender: broadcast::Sender<RoomSendQueueUpdate>,
        locally_enabled: Arc<AtomicBool>,
        global_error_sender: broadcast::Sender<SendQueueRoomError>,
        is_dropping: Arc<AtomicBool>,
        report_media_upload_progress: Arc<AtomicBool>,
    ) {
        trace!("spawned the sending task");

        let room_id = room.room_id();

        // Added for Dirac: what was taken back in an earlier run is not sent.
        if let Some(room) = room.get() {
            queue.taken_back.read(room.client().state_store()).await;
        }

        loop {
            // A request to shut down should be preferred above everything else.
            if is_dropping.load(Ordering::SeqCst) {
                trace!("shutting down!");
                break;
            }

            // Try to apply dependent requests now; those applying to previously
            // failed attempts (local echoes) would succeed now.
            let mut new_updates = Vec::new();
            let mut promoted_edits = Vec::new();
            // Changed for Dirac: what was refused and yet arrived is sent.
            if let Err(err) = queue.settle_arrived(&mut new_updates).await {
                warn!("errors when settling events that arrived: {err}");
            }
            if let Err(err) =
                queue.apply_dependent_requests(&mut new_updates, &mut promoted_edits).await
            {
                warn!("errors when applying dependent requests: {err}");
            }

            // Changed for Dirac: an edit queued while its event was being sent
            // is now a request of its own; observers learn of it as of any
            // local echo, so that a timeline shows it on the sent event at
            // once rather than once the homeserver gives it back.
            if !promoted_edits.is_empty()
                && let Some(room) = room.get()
            {
                let room_queue = room.send_queue();
                for (transaction_id, serialized_event, created_at) in promoted_edits {
                    new_updates.push(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
                        transaction_id: transaction_id.clone(),
                        content: LocalEchoContent::Event {
                            serialized_event,
                            send_handle: SendHandle {
                                room: room_queue.clone(),
                                transaction_id,
                                media_handles: vec![],
                                created_at,
                            },
                            send_error: None,
                        },
                    }));
                }
            }

            for up in new_updates {
                send_update(&global_update_sender, &update_sender, room_id, up);
            }

            if !locally_enabled.load(Ordering::SeqCst) {
                trace!("not enabled, sleeping");
                // Wait for an explicit wakeup.
                notifier.notified().await;
                continue;
            }

            let (queued_request, cancel_upload_rx) = match queue.peek_next_to_send().await {
                Ok(Some(request)) => request,

                Ok(None) => {
                    trace!("queue is empty or blocked on a wedged request, sleeping");
                    // Wait for an explicit wakeup.
                    notifier.notified().await;
                    continue;
                }

                Err(err) => {
                    warn!("error when loading next request to send: {err}");
                    // Don't hammer a failing store; back off a bit before
                    // retrying.
                    matrix_sdk_common::sleep::sleep(STORE_ERROR_BACKOFF).await;
                    continue;
                }
            };

            let txn_id = queued_request.transaction_id.clone();
            let is_act = acts_on(&queued_request.kind).is_some();
            trace!(txn_id = %txn_id, "received a request to send!");

            let Some(room) = room.get() else {
                if is_dropping.load(Ordering::SeqCst) {
                    break;
                }
                error!("the weak room couldn't be upgraded but we're not shutting down?");
                continue;
            };

            // If this is a media/gallery upload, prepare the following:
            //
            // - transaction id for the related media event request,
            // - progress metadata to feed the final media upload progress
            // - an observable to watch the media upload progress.
            let (related_txn_id, media_upload_progress_info, http_progress) =
                if let QueuedRequestKind::MediaUpload {
                    cache_key,
                    thumbnail_source,
                    #[cfg(feature = "unstable-msc4274")]
                    accumulated,
                    related_to,
                    ..
                } = &queued_request.kind
                {
                    // Prepare to watch and communicate the request's progress
                    // for media uploads, if it has been requested.
                    let (media_upload_progress_info, http_progress) =
                        if report_media_upload_progress.load(Ordering::SeqCst) {
                            let media_upload_progress_info =
                                RoomSendQueue::create_media_upload_progress_info(
                                    &queued_request.transaction_id,
                                    related_to,
                                    cache_key,
                                    thumbnail_source.as_ref(),
                                    #[cfg(feature = "unstable-msc4274")]
                                    accumulated,
                                    &room,
                                    &queue,
                                )
                                .await;

                            let progress = RoomSendQueue::create_media_upload_progress_observable(
                                &media_upload_progress_info,
                                related_to,
                                &update_sender,
                            );

                            (Some(media_upload_progress_info), Some(progress))
                        } else {
                            Default::default()
                        };

                    (Some(related_to.clone()), media_upload_progress_info, http_progress)
                } else {
                    Default::default()
                };

            // A sync can bring it before its answer comes.
            let tried_before = queued_request.as_event().is_some() && {
                // Under one lock: what arrived may be noted at any moment.
                let mut tried = queue.tried.lock();
                let known = tried.contains_key(&txn_id);
                tried.entry(txn_id.clone()).or_insert(None);
                known
            };

            let dispatched = Arc::new(AtomicBool::new(false));
            let handled = Self::handle_request(
                &room,
                queued_request,
                cancel_upload_rx,
                http_progress,
                dispatched.clone(),
            )
            .await;
            if dispatched.load(Ordering::SeqCst) {
                queue.unsent.lock().remove(&txn_id);
            }
            // One that a sync brought meanwhile had arrived before this run.
            let unsure = tried_before || dispatched.load(Ordering::SeqCst);
            queue.tried.lock().retain(|txn, arrived| {
                *txn != txn_id || (handled.is_err() && (unsure || arrived.is_some()))
            });
            match handled {
                Ok((Some(parent_key), encryption_info)) => match queue
                    .mark_as_sent(&txn_id, parent_key.clone())
                    .await
                {
                    Ok(()) => match parent_key {
                        SentRequestKey::Event { event_id, event, event_type } => {
                            // Added for Dirac: what the user took back
                            // meanwhile is not shown again.
                            let taken_back = queue.taken_back.has(room_id, &txn_id);
                            send_update(
                                &global_update_sender,
                                &update_sender,
                                room_id,
                                RoomSendQueueUpdate::SentEvent {
                                    transaction_id: txn_id.clone(),
                                    event_id: event_id.clone(),
                                },
                            );

                            // The event has been sent to the server and the
                            // server has received it. Yepee! Now, we usually
                            // wait on the server to give us back the event via
                            // the sync.
                            //
                            // Problem: sometimes the network lags, can be down,
                            // or the server may be slow; well, anything can
                            // happen.
                            //
                            // It results in a weird situation where the user
                            // sees its event being sent, then disappears before
                            // it's received again from the server.
                            //
                            // To avoid this situation, we eagerly save the
                            // event in the Event Cache. It's similar to what
                            // would happen if the event was echoed back from
                            // the server via the sync, but we avoid any network
                            // issues. The Event Cache is smart enough to
                            // deduplicate events based on the event ID, so it's
                            // safe to do that.
                            //
                            // If this little feature fails, it MUST NOT stop
                            // the Send Queue. Any errors are logged, but the
                            // Send Queue will continue as if everything
                            // happened successfully. This feature is not
                            // considered “crucial”.
                            if taken_back {
                                debug!("Not saving the sent event: it was taken back");
                            } else if let Some(event_cache) = room.client().event_cache()
                                && let Ok((room_event_cache, _drop_handles)) =
                                    event_cache.room(room.room_id()).await
                            {
                                let event = build_timeline_event(
                                    &event_id,
                                    &txn_id,
                                    MilliSecondsSinceUnixEpoch::now().get(),
                                    room.client().user_id().expect("Client must be logged-in"),
                                    &event_type,
                                    event.into_json(),
                                );

                                let timeline_event = match serde_json::value::to_raw_value(&event)
                                    .map(Raw::from_json)
                                {
                                    Ok(event) => match encryption_info {
                                        #[cfg(feature = "e2e-encryption")]
                                        Some(encryption_info) => {
                                            use matrix_sdk_base::deserialized_responses::DecryptedRoomEvent;
                                            let decrypted_event = DecryptedRoomEvent {
                                                event: event.cast_unchecked(),
                                                encryption_info: Arc::new(encryption_info),
                                                unsigned_encryption_info: None,
                                            };
                                            Some(TimelineEvent::from_decrypted(
                                                decrypted_event,
                                                None,
                                            ))
                                        }
                                        _ => Some(TimelineEvent::from_plaintext(event)),
                                    },
                                    Err(err) => {
                                        error!(
                                            ?err,
                                            "Failed to build the (sync) event before the saving in the Event Cache"
                                        );
                                        None
                                    }
                                };

                                // In case of an error, just log the error but
                                // don't stop the Send Queue. This feature is
                                // not crucial.
                                if let Some(timeline_event) = timeline_event
                                    && let Err(err) = room_event_cache
                                        .insert_sent_event_from_send_queue(timeline_event)
                                        .await
                                {
                                    error!(
                                        ?err,
                                        "Failed to save the sent event in the Event Cache"
                                    );
                                }
                            } else {
                                info!(
                                    "Cannot insert the sent event in the Event Cache because \
                                    either the room no longer exists, or the Room Event Cache cannot be retrieved"
                                );
                            }
                        }

                        SentRequestKey::Media(sent_media_info) => {
                            // Generate some final progress information, even if
                            // incremental progress wasn't requested.
                            let index =
                                media_upload_progress_info.as_ref().map_or(0, |info| info.index);
                            let progress = media_upload_progress_info
                                .as_ref()
                                .map(|info| {
                                    AbstractProgress { current: info.bytes, total: info.bytes }
                                        + info.offsets
                                })
                                .unwrap_or(AbstractProgress { current: 1, total: 1 });

                            // Purposefully don't use `send_update` here,
                            // because we don't want to notify the global
                            // listeners about an upload progress update.
                            let _ = update_sender.send(RoomSendQueueUpdate::MediaUpload {
                                related_to: related_txn_id.as_ref().unwrap_or(&txn_id).clone(),
                                file: Some(sent_media_info.file),
                                index,
                                progress,
                            });
                        }

                        SentRequestKey::Redaction { event_id, redacts, reason } => {
                            // The redaction event has been sent to the server
                            // and the server has received it. It's safe to
                            // cache the event now to avoid any inconsistencies
                            // until the server sends down the remote echo via
                            // the sync.
                            if let Some(event_cache) = room.client().event_cache()
                                && let Ok((room_event_cache, _drop_handles)) =
                                    event_cache.room(room.room_id()).await
                            {
                                let content_field_redacts = room.version().is_some_and(|id| {
                                    id.rules()
                                        .is_some_and(|rules| rules.redaction.content_field_redacts)
                                });

                                let event = build_redaction_event(
                                    &event_id,
                                    MilliSecondsSinceUnixEpoch::now().get(),
                                    room.client().user_id().expect("Client must be logged-in"),
                                    &redacts,
                                    reason.as_deref(),
                                    content_field_redacts,
                                );

                                let timeline_event = match serde_json::value::to_raw_value(&event)
                                    .map(Raw::from_json)
                                {
                                    Ok(event) => Some(TimelineEvent::from_plaintext(event)),
                                    Err(err) => {
                                        error!(
                                            ?err,
                                            "Failed to build the (sync) redaction event before the saving in the Event Cache"
                                        );
                                        None
                                    }
                                };

                                // In case of an error, just log the error but
                                // don't stop the Send Queue. This feature is
                                // not crucial.
                                if let Some(timeline_event) = timeline_event
                                    && let Err(err) = room_event_cache
                                        .insert_sent_event_from_send_queue(timeline_event)
                                        .await
                                {
                                    error!(
                                        ?err,
                                        "Failed to save the sent redaction event in the Event Cache"
                                    );
                                }
                            } else {
                                info!(
                                    "Cannot insert the sent redaction event in the Event Cache because \
                                    either the room no longer exists, or the Room Event Cache cannot be retrieved"
                                );
                            }
                            // A pending redaction hides the room preview. The
                            // cache must apply it before observers hear it finished.
                            send_update(
                                &global_update_sender,
                                &update_sender,
                                room_id,
                                RoomSendQueueUpdate::SentEvent { transaction_id: txn_id, event_id },
                            );
                        }
                    },

                    Err(err) => {
                        warn!("unable to mark queued request as sent: {err}");
                    }
                },

                Ok((None, _)) => {
                    debug!("Request has been aborted while running, continuing.");
                }

                // The server already has this exact reaction from us (sent from
                // another device, or by an earlier attempt it no longer
                // remembers), so there's nothing left to do. Wedging would
                // block the room for good: every retry gets the same answer.
                Err(err)
                    if err.client_api_error_kind() == Some(&ErrorKind::DuplicateAnnotation) =>
                {
                    debug!(txn_id = %txn_id, "the server already has this reaction, dropping it");

                    queue.mark_as_not_being_sent(&txn_id).await;

                    match queue.remove_duplicate(&txn_id).await {
                        Ok(true) => send_update(
                            &global_update_sender,
                            &update_sender,
                            room_id,
                            RoomSendQueueUpdate::CancelledLocalEvent { transaction_id: txn_id },
                        ),

                        // Removed meanwhile (aborted before we got here);
                        // nothing to report.
                        Ok(false) => {}

                        Err(storage_error) => {
                            // Still queued, so it would be sent again right
                            // away, over and over: stop the queue instead.
                            error!(
                                txn_id = %txn_id,
                                "couldn't drop the duplicate reaction, disabling the queue: {storage_error}"
                            );
                            locally_enabled.store(false, Ordering::SeqCst);
                        }
                    }
                }

                Err(err) => {
                    let is_recoverable = match err {
                        crate::Error::Http(ref http_err) => {
                            // All transient errors are recoverable.
                            // Changed for Dirac: also those of a request this
                            // one needed first, and everything else that is
                            // not Matrix's own refusal.
                            http_err.may_pass()
                        }

                        // `ConcurrentRequestFailed` typically happens because
                        // of an HTTP failure; since we don't get the underlying
                        // error, be lax and consider it recoverable, and let
                        // observers decide to retry it or not. At some point
                        // we'll get the actual underlying error.
                        crate::Error::ConcurrentRequestFailed => true,

                        // Changed for Dirac: the room's encryption is not
                        // settled yet; nothing went out, and deciding again
                        // later settles it (see `EncryptionHold`).
                        crate::Error::RoomKeyRecipientsUnsettled => true,
                        crate::Error::EncryptionHeld(hold) => hold.is_recoverable(),

                        // As of 2024-06-27, all other error types are considered unrecoverable.
                        _ => false,
                    };

                    if is_recoverable {
                        let asked = room.asked_to_wait(&err);
                        *queue.asked_until.lock() = asked.map(|asked| Instant::now() + asked);
                        // Changed for Dirac: a reaction, a deletion or a vote
                        // lets the messages behind it go first from now on. A
                        // homeserver that failed at it, rather than one that
                        // is busy or away, may well take those: the queue goes
                        // on with them at once.
                        if is_act {
                            queue.set_aside(&txn_id);
                        }
                        if is_act && failed_at_request(&err) {
                            warn!(txn_id = %txn_id, error = ?err, "Recoverable error when sending request: {err}, setting it aside");
                        } else {
                            // Disable the queue for this room; there's nothing else
                            // blocking it, and whatever caused the failure is
                            // likely to affect the next requests too.
                            locally_enabled.store(false, Ordering::SeqCst);

                            warn!(txn_id = %txn_id, error = ?err, "Recoverable error when sending request: {err}, disabling send queue");
                        }

                        // In this case, we intentionally keep the request in
                        // the queue, but mark it as not being sent anymore.
                        queue.mark_as_not_being_sent(&txn_id).await;

                        // Let observers know about a failure _after_ we've
                        // marked the item as not being sent anymore. Otherwise,
                        // there's a possible race where a caller might try to
                        // remove an item, while it's still marked as being
                        // sent, resulting in a cancellation failure.
                    } else {
                        warn!(txn_id = %txn_id, error = ?err, "Unrecoverable error when sending request: {err}");

                        // Mark the request as wedged, so it's not picked at any
                        // future point; it will also block subsequent requests
                        // in the same room from being sent, until it's unwedged
                        // or removed, so as to preserve ordering.
                        if let Err(storage_error) =
                            queue.mark_as_wedged(&txn_id, QueueWedgeError::from(&err)).await
                        {
                            // Nothing recorded the wedge, so the request would
                            // be picked up and sent again right away, over and
                            // over; disabling the queue is the only brake left.
                            error!(
                                "unable to mark request as wedged, disabling the queue: {storage_error}"
                            );
                            locally_enabled.store(false, Ordering::SeqCst);
                        }
                    }

                    let error = Arc::new(err);

                    let _ = global_error_sender.send(SendQueueRoomError {
                        room_id: room_id.to_owned(),
                        error: error.clone(),
                        is_recoverable,
                    });

                    send_update(
                        &global_update_sender,
                        &update_sender,
                        room_id,
                        RoomSendQueueUpdate::SendError {
                            transaction_id: related_txn_id.unwrap_or(txn_id),
                            error,
                            is_recoverable,
                        },
                    );
                }
            }
        }

        info!("exited sending task");
    }

    /// Handles a single request and returns the [`SentRequestKey`] on success
    /// (unless the request was cancelled, in which case it'll return `None`).
    async fn handle_request(
        room: &Room,
        request: QueuedRequest,
        cancel_upload_rx: Option<oneshot::Receiver<()>>,
        progress: Option<SharedObservable<TransmissionProgress>>,
        dispatched: Arc<AtomicBool>,
    ) -> Result<(Option<SentRequestKey>, Option<EncryptionInfo>), crate::Error> {
        // Changed for Dirac: see `http_client::aside`. A file goes over
        // connections of its own already.
        #[cfg(not(target_family = "wasm"))]
        let _waits = (!matches!(request.kind, QueuedRequestKind::MediaUpload { .. }))
            .then(|| room.client.http_client().message_waits());
        match request.kind {
            QueuedRequestKind::Event {
                content,
                extra_content,
                #[cfg(feature = "unstable-msc4354")]
                sticky_duration,
                local_media,
            } => {
                let (event, event_type) = upload::merge_extra_content(content, extra_content)
                    .map_err(|err| crate::Error::UnknownError(Box::new(err)))?
                    .into_raw();

                // Changed for Dirac: waited for as long as a plain client
                // waits, rather than the 30 seconds of other requests: a
                // homeserver that takes 30 to 40 seconds to accept a message
                // accepts it, and a send cut off then would stop the room's
                // queue. Sent again under the same transaction ID.
                let future = room
                    .send_raw(&event_type, &event)
                    .with_transaction_id(&request.transaction_id)
                    .with_request_config(RequestConfig::short_retry().timeout(EVENT_SEND_TIMEOUT))
                    .with_local_media(local_media)
                    .held_briefly()
                    .noting_dispatch(dispatched);

                #[cfg(feature = "unstable-msc4354")]
                let future = match sticky_duration {
                    Some(duration) => {
                        future.with_sticky_duration(Duration::from_millis(duration.get().into()))
                    }
                    None => future,
                };

                let result = future.await?;

                trace!(txn_id = %request.transaction_id, event_id = %result.response.event_id, "event successfully sent");

                Ok((
                    Some(SentRequestKey::Event {
                        event_id: result.response.event_id,
                        event,
                        event_type,
                    }),
                    result.encryption_info,
                ))
            }

            QueuedRequestKind::MediaUpload {
                content_type,
                cache_key,
                thumbnail_source,
                related_to: relates_to,
                #[cfg(feature = "unstable-msc4274")]
                accumulated,
            } => {
                trace!(%relates_to, "uploading media related to event");

                let fut = async move {
                    let data = room
                        .client()
                        .media_store()
                        .lock()
                        .await?
                        .get_media_content(&cache_key)
                        .await?
                        .ok_or(crate::Error::SendQueueWedgeError(Box::new(
                            QueueWedgeError::MissingMediaContent,
                        )))?;

                    let mime = Mime::from_str(&content_type).map_err(|_| {
                        crate::Error::SendQueueWedgeError(Box::new(
                            QueueWedgeError::InvalidMimeType { mime_type: content_type.clone() },
                        ))
                    })?;

                    // Changed for Dirac: decided for this upload alone (see
                    // `Room::encryption_state_for_sending`). What the upload
                    // needs to know first is asked for before that: the
                    // decision would be old after it.
                    #[cfg(feature = "e2e-encryption")]
                    room.client().load_or_fetch_max_upload_size().await?;
                    #[cfg(feature = "e2e-encryption")]
                    let (state, decided) = room.decide_sending_encryption().await?;
                    #[cfg(feature = "e2e-encryption")]
                    let media_source = if state != crate::room::SendingEncryption::ConfirmedPlain {
                        trace!("upload will be encrypted (encrypted room)");

                        let mut cursor = std::io::Cursor::new(data);
                        let mut req = room
                            .client
                            .upload_encrypted_file(&mut cursor)
                            .with_request_config(RequestConfig::short_retry());
                        if let Some(progress) = progress {
                            req = req.with_send_progress_observable(progress);
                        }
                        let encrypted_file = req.await?;

                        MediaSource::Encrypted(Box::new(encrypted_file))
                    } else {
                        trace!("upload will be in clear text (room without encryption)");

                        // Sent once, also across a token refresh: the room
                        // may turn encryption on before a retry, so a failure
                        // goes back through the decision above before the
                        // next attempt, which is checked once more right
                        // before it goes.
                        let request_config =
                            Media::upload_config(RequestConfig::short_retry().no_replay(), &data);
                        room.check_plain_dispatch()?;
                        let mut req = room
                            .client()
                            .media()
                            .upload(&mime, data, Some(request_config))
                            .with_dispatch_guard(Some(room.plain_dispatch_guard(decided)));
                        if let Some(progress) = progress {
                            req = req.with_send_progress_observable(progress);
                        }
                        let res = req.await?;

                        MediaSource::Plain(res.content_uri)
                    };

                    #[cfg(not(feature = "e2e-encryption"))]
                    let media_source = {
                        let request_config =
                            Media::upload_config(RequestConfig::short_retry(), &data);
                        let mut req =
                            room.client().media().upload(&mime, data, Some(request_config));
                        if let Some(progress) = progress {
                            req = req.with_send_progress_observable(progress);
                        }
                        let res = req.await?;
                        MediaSource::Plain(res.content_uri)
                    };

                    let uri = match &media_source {
                        MediaSource::Plain(uri) => uri,
                        MediaSource::Encrypted(encrypted_file) => &encrypted_file.url,
                    };
                    trace!(%relates_to, mxc_uri = %uri, "media successfully uploaded");

                    Ok((
                        Some(SentRequestKey::Media(SentMediaInfo {
                            file: media_source,
                            thumbnail: thumbnail_source,
                            #[cfg(feature = "unstable-msc4274")]
                            accumulated,
                        })),
                        None,
                    ))
                };

                let wait_for_cancel = async move {
                    if let Some(rx) = cancel_upload_rx {
                        rx.await
                    } else {
                        std::future::pending().await
                    }
                };

                tokio::select! {
                    biased;

                    _ = wait_for_cancel => {
                        Ok((None, None))
                    }

                    res = fut => {
                        res
                    }
                }
            }

            QueuedRequestKind::Redaction { redacts, reason } => {
                // Changed for Dirac: like an event, not tried again here for
                // minutes, which would hold up the rest of the queue.
                let result = room
                    .redact_with_config(
                        &redacts,
                        reason.as_deref(),
                        Some(request.transaction_id.clone()),
                        Some(RequestConfig::short_retry().timeout(EVENT_SEND_TIMEOUT)),
                    )
                    .await?;

                trace!(txn_id = %request.transaction_id, event_id = %result.event_id, "redaction successfully sent");

                Ok((
                    Some(SentRequestKey::Redaction { event_id: result.event_id, redacts, reason }),
                    None,
                ))
            }
        }
    }

    /// Returns whether the room is enabled, at the room level.
    pub fn is_enabled(&self) -> bool {
        self.inner.locally_enabled.load(Ordering::SeqCst)
    }

    /// Added for Dirac: whether something is left that is only tried again
    /// once the queue is enabled again, though the queue may be going on
    /// with the rest.
    pub fn needs_restart(&self) -> bool {
        let aside = self.inner.queue.aside.lock();
        !self.is_enabled()
            || (!aside.due && !aside.requests.is_empty())
            || self.inner.queue.edit_left.load(Ordering::SeqCst)
    }

    /// Added for Dirac: what is left of the wait the homeserver asked for when
    /// it refused the request that failed last. Kept here for whoever missed
    /// the notice of that failure.
    pub fn asked_to_wait(&self) -> Duration {
        let until = *self.inner.queue.asked_until.lock();
        until.map_or(Duration::ZERO, |until| until.saturating_duration_since(Instant::now()))
    }

    /// Changed for Dirac: makes the next media or gallery request fail at its
    /// `write`th write to the queue, counting from zero. For tests.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn fail_next_media_write(&self, write: usize) {
        *self.inner.queue.fail_media_write.lock() = Some(write);
    }

    /// Changed for Dirac: makes the next `count` looks for the rows of
    /// attachments that can never be sent fail as on a store error. For
    /// tests.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn fail_next_sweeps(&self, count: usize) {
        self.inner.queue.fail_sweeps.store(count, Ordering::SeqCst);
    }

    /// Set the locally enabled flag for this room queue.
    pub fn set_enabled(&self, enabled: bool) {
        // Changed for Dirac: what was set aside is tried again as well.
        if enabled {
            self.inner.queue.aside.lock().due = true;
        }
        self.inner.locally_enabled.store(enabled, Ordering::SeqCst);

        // No need to wake a task to tell it it's been disabled, so only notify
        // if we're re-enabling the queue.
        if enabled {
            self.inner.notifier.notify_one();
        }
    }

    /// Send an update on the room send queue channel, and on the global send
    /// queue channel, i.e. it sends a [`RoomSendQueueUpdate`] and a
    /// [`SendQueueUpdate`].
    fn send_update(&self, update: RoomSendQueueUpdate) {
        let _ = self.inner.update_sender.send(update.clone());
        let _ = self
            .inner
            .global_update_sender
            .send(SendQueueUpdate { room_id: self.inner.room.room_id().to_owned(), update });
    }

    /// Clear the wedged status of every request that was wedged because the
    /// access token had been rejected.
    async fn unwedge_requests_with_expired_token(&self) {
        let transaction_ids = match self.inner.queue.requests_with_expired_token().await {
            Ok(transaction_ids) => transaction_ids,
            Err(err) => {
                warn!("error when looking for requests wedged by an expired token: {err}");
                return;
            }
        };

        for transaction_id in transaction_ids {
            if let Err(err) = self.unwedge_request(&transaction_id).await {
                warn!(%transaction_id, "error when unwedging a request: {err}");
            }
        }
    }

    /// Clear a request's wedged status and wake the queue up so it's tried
    /// again.
    async fn unwedge_request(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<(), RoomSendQueueError> {
        self.inner
            .queue
            .mark_as_unwedged(transaction_id)
            .await
            .map_err(RoomSendQueueError::StorageError)?;

        // Wake up the queue, in case the room was asleep before unwedging the
        // request.
        self.inner.notifier.notify_one();

        self.send_update(RoomSendQueueUpdate::RetryEvent {
            transaction_id: transaction_id.to_owned(),
        });

        Ok(())
    }
}

fn send_update(
    global_update_sender: &broadcast::Sender<SendQueueUpdate>,
    update_sender: &broadcast::Sender<RoomSendQueueUpdate>,
    room_id: &RoomId,
    update: RoomSendQueueUpdate,
) {
    let _ = update_sender.send(update.clone());
    let _ = global_update_sender.send(SendQueueUpdate { room_id: room_id.to_owned(), update });
}

impl From<&crate::Error> for QueueWedgeError {
    fn from(value: &crate::Error) -> Self {
        match value {
            #[cfg(feature = "e2e-encryption")]
            crate::Error::OlmError(error) => match &**error {
                OlmError::SessionRecipientCollectionError(error) => match error {
                    SessionRecipientCollectionError::VerifiedUserHasUnsignedDevice(user_map) => {
                        QueueWedgeError::InsecureDevices { user_device_map: user_map.clone() }
                    }

                    SessionRecipientCollectionError::VerifiedUserChangedIdentity(users) => {
                        QueueWedgeError::IdentityViolations { users: users.clone() }
                    }

                    SessionRecipientCollectionError::CrossSigningNotSetup
                    | SessionRecipientCollectionError::SendingFromUnverifiedDevice => {
                        QueueWedgeError::CrossVerificationRequired
                    }
                },
                _ => QueueWedgeError::GenericApiError { msg: value.to_string() },
            },

            // Flatten errors of `Self` type.
            crate::Error::SendQueueWedgeError(error) => *error.clone(),

            // Changed for Dirac: kept with its reason, which the user acts on.
            crate::Error::EncryptionHeld(hold) => QueueWedgeError::EncryptionHeld { hold: *hold },

            crate::Error::Http(error) if error.is_rejected_token() => {
                QueueWedgeError::ExpiredAccessToken
            }

            _ => QueueWedgeError::GenericApiError { msg: value.to_string() },
        }
    }
}

struct RoomSendQueueInner {
    /// The room which this send queue relates to.
    room: WeakRoom,

    /// Global sender to send [`SendQueueUpdate`].
    ///
    /// See [`SendQueue::subscribe`].
    global_update_sender: broadcast::Sender<SendQueueUpdate>,

    /// Broadcaster for notifications about the statuses of requests to be sent.
    ///
    /// Can be subscribed to from the outside.
    ///
    /// See [`RoomSendQueue::subscribe`].
    update_sender: broadcast::Sender<RoomSendQueueUpdate>,

    /// Queue of requests that are either to be sent, or being sent.
    ///
    /// When a request has been sent to the server, it is removed from that
    /// queue _after_ being sent. That way, we will retry sending upon failure,
    /// in the same order requests have been inserted in the first place.
    queue: QueueStorage,

    /// A notifier that's updated any time common data is touched (stopped or
    /// enabled statuses), or the associated room [`QueueStorage`].
    notifier: Arc<Notify>,

    /// Should the room process new requests or not (because e.g. it might be
    /// running off the network)?
    locally_enabled: Arc<AtomicBool>,

    /// Handle to the actual sending task. Unused, but kept alive along this
    /// data structure.
    _task: BackgroundTaskHandle,
}

/// Added for Dirac: the transaction ID that this device sent the event with, as
/// the homeserver gives it back.
fn sent_as(own_user: &UserId, event: &TimelineEvent) -> Option<OwnedTransactionId> {
    #[derive(serde::Deserialize)]
    struct Unsigned {
        transaction_id: Option<OwnedTransactionId>,
    }
    let unsigned = event.raw().get_field::<Unsigned>("unsigned").ok()??;
    unsigned.transaction_id.filter(|_| event.sender().as_deref() == Some(own_user))
}

/// Added for Dirac: wakes the queues whose events a sync brought, once it is
/// dropped: an edit that follows such an event reads it in the event cache.
#[must_use = "the queues go on when this is dropped"]
pub(crate) struct GoOn(Vec<Arc<Notify>>);

impl Drop for GoOn {
    fn drop(&mut self) {
        for notifier in &self.0 {
            notifier.notify_one();
        }
    }
}

/// Added for Dirac: whether the homeserver gave the event as redacted.
fn is_redacted(event: &TimelineEvent) -> bool {
    #[derive(serde::Deserialize)]
    struct Unsigned {
        redacted_because: Option<serde::de::IgnoredAny>,
    }
    let unsigned = event.raw().get_field::<Unsigned>("unsigned").ok().flatten();
    unsigned.is_some_and(|unsigned| unsigned.redacted_because.is_some())
}

/// Added for Dirac: what became of a request the user took back.
enum Deletion {
    /// It is out of the queue.
    Removed,
    /// It was not in the queue.
    NotFound,
    /// A sync brought its event already. It is still in the queue.
    Arrived,
}

/// Information about a request being sent right this moment.
struct BeingSentInfo {
    /// Transaction id of the thing being sent.
    transaction_id: OwnedTransactionId,

    /// For an upload request, a trigger to cancel the upload before it
    /// completes.
    cancel_upload: Option<oneshot::Sender<()>>,
}

impl BeingSentInfo {
    /// Aborts the upload, if a trigger is available.
    ///
    /// Consumes the object because the sender is a oneshot and will be consumed
    /// upon sending.
    fn cancel_upload(self) -> bool {
        if let Some(cancel_upload) = self.cancel_upload {
            let _ = cancel_upload.send(());
            true
        } else {
            false
        }
    }
}

/// A specialized lock that guards both against the state store and the
/// [`Self::being_sent`] data.
#[derive(Clone)]
struct StoreLock {
    /// Reference to the client, to get access to the underlying store.
    client: WeakClient,

    /// The one queued request that is being sent at the moment, along with
    /// associated data that can be useful to act upon it.
    ///
    /// Also used as the lock to access the state store.
    being_sent: Arc<Mutex<Option<BeingSentInfo>>>,
}

impl StoreLock {
    /// Gets a hold of the locked store and [`Self::being_sent`] pair.
    async fn lock(&self) -> StoreLockGuard {
        StoreLockGuard {
            client: self.client.clone(),
            being_sent: self.being_sent.clone().lock_owned().await,
        }
    }
}

/// A lock guard obtained through locking with [`StoreLock`]. `being_sent` data.
struct StoreLockGuard {
    /// Reference to the client, to get access to the underlying store.
    client: WeakClient,

    /// The one queued request that is being sent at the moment, along with
    /// associated data that can be useful to act upon it.
    being_sent: OwnedMutexGuard<Option<BeingSentInfo>>,
}

impl StoreLockGuard {
    /// Get a client from the locked state, useful to get a handle on a store.
    fn client(&self) -> Result<Client, RoomSendQueueStorageError> {
        self.client.get().ok_or(RoomSendQueueStorageError::ClientShuttingDown)
    }
}

/// Added for Dirac: how many other requests go before one that was set aside
/// and is due.
const GO_BEFORE_ASIDE: usize = 10;

/// Added for Dirac: the reactions, deletions and votes that failed and are
/// tried again later. What does not depend on them goes first, up to
/// [`GO_BEFORE_ASIDE`] requests.
struct Aside {
    /// In the order they are tried again.
    requests: Vec<OwnedTransactionId>,
    /// Whether they may be tried now: from when the queue is enabled until
    /// one of them fails.
    due: bool,
    /// How many others went while one of them was due.
    passed: usize,
}

impl Aside {
    /// What is sent next: the first request that is not set aside, nor acts
    /// on the same event as one that is (a second vote never overtakes the
    /// first); then what is set aside, or once enough others went before it.
    /// A request that failed for good holds back what was queued after it,
    /// which what is set aside was not.
    fn next<'a>(&mut self, queued: &'a [QueuedRequest]) -> Option<&'a QueuedRequest> {
        let find = |txn: &OwnedTransactionId| queued.iter().find(|req| req.transaction_id == *txn);
        self.requests.retain(|txn| find(txn).is_some());
        let targets: Vec<_> =
            self.requests.iter().filter_map(find).filter_map(|req| acts_on(&req.kind)).collect();
        let first = queued.iter().find(|req| {
            !self.requests.contains(&req.transaction_id)
                && (targets.is_empty()
                    || acts_on(&req.kind).is_none_or(|target| !targets.contains(&target)))
        });
        let aside = self.requests.first().filter(|_| self.due).and_then(find);
        match first {
            Some(request)
                if !request.is_wedged() && (aside.is_none() || self.passed < GO_BEFORE_ASIDE) =>
            {
                self.passed = if aside.is_some() { self.passed + 1 } else { 0 };
                Some(request)
            }
            _ => {
                self.passed = 0;
                aside.or(first)
            }
        }
    }
}

/// Added for Dirac: the event a request reacts to, deletes, votes in or ends;
/// `None` for a message, an edit or a file.
fn acts_on(kind: &QueuedRequestKind) -> Option<OwnedEventId> {
    match kind {
        QueuedRequestKind::Redaction { redacts, .. } => Some(redacts.clone()),
        QueuedRequestKind::Event { content, .. } => {
            #[derive(serde::Deserialize)]
            struct Relation {
                event_id: OwnedEventId,
            }
            let (content, event_type) = content.raw();
            matches!(
                event_type,
                "m.reaction"
                    | "m.poll.response"
                    | "org.matrix.msc3381.poll.response"
                    | "m.poll.end"
                    | "org.matrix.msc3381.poll.end"
            )
            .then(|| content.get_field::<Relation>("m.relates_to").ok().flatten())
            .flatten()
            .map(|relation| relation.event_id)
        }
        QueuedRequestKind::MediaUpload { .. } => None,
    }
}

/// Added for Dirac: whether the homeserver answered this request with an
/// error, other than that it is busy.
fn failed_at_request(error: &crate::Error) -> bool {
    error
        .as_client_api_error()
        .is_some_and(|answer| !matches!(answer.status_code.as_u16(), 429 | 503))
}

#[derive(Clone)]
struct QueueStorage {
    /// A lock to make sure the state store is only accessed once at a time, to
    /// make some store operations atomic.
    store: StoreLock,

    /// To which room is this storage related.
    room_id: OwnedRoomId,

    /// In-memory mapping of media transaction IDs to thumbnail sizes for the
    /// purpose of progress reporting.
    ///
    /// The keys are the transaction IDs for sending the media or gallery event
    /// after all uploads have finished. This allows us to easily clean up the
    /// cache after the event was sent.
    ///
    /// For media uploads, the value vector will always have a single element.
    ///
    /// For galleries, some gallery items might not have a thumbnail while
    /// others do. Since we access the thumbnails by their index within the
    /// gallery, the vector needs to hold optional usize's.
    thumbnail_file_sizes: Arc<SyncMutex<HashMap<OwnedTransactionId, Vec<Option<usize>>>>>,

    /// Changed for Dirac: for tests, the write of a media or gallery request
    /// that fails, counting from zero.
    #[cfg(any(test, feature = "testing"))]
    fail_media_write: Arc<SyncMutex<Option<usize>>>,

    /// Changed for Dirac: whether the rows of attachments that can never be
    /// sent may be in the store, and have to be looked for before the next
    /// pick or read: at start, and after an attachment's rows could not be
    /// taken back or a look failed.
    needs_sweep: Arc<AtomicBool>,

    /// Added for Dirac: what waits behind the rest after a failure.
    aside: Arc<SyncMutex<Aside>>,

    /// Added for Dirac: the events queued in this run that the homeserver
    /// surely does not have: an edit of one goes into it. It may have any
    /// other, whose edit goes into it and follows it as well.
    unsent: Arc<SyncMutex<HashSet<OwnedTransactionId>>>,

    /// Added for Dirac: the events tried in this run that the homeserver may
    /// have, whatever a later try was answered with, each with its ID once a
    /// sync brought it.
    tried: Arc<SyncMutex<HashMap<OwnedTransactionId, Option<OwnedEventId>>>>,

    /// Added for Dirac: the events the user deleted while the homeserver may
    /// have had them already, of all rooms (see
    /// [`RoomSendQueue::take_out_deleted`]).
    taken_back: Arc<TakenBack>,

    /// Added for Dirac: whether an edit still waits though its event was sent,
    /// as the event could not be asked for.
    edit_left: Arc<AtomicBool>,

    /// Added for Dirac: see [`RoomSendQueue::asked_to_wait`].
    asked_until: Arc<SyncMutex<Option<Instant>>>,

    /// Changed for Dirac: for tests, how many of the next looks for such
    /// rows fail as on a store error.
    #[cfg(any(test, feature = "testing"))]
    fail_sweeps: Arc<std::sync::atomic::AtomicUsize>,
}

/// Changed for Dirac: a media or gallery request that could not be queued.
pub(super) struct PushMediaError {
    pub(super) error: RoomSendQueueStorageError,
    /// Some of the rows it wrote could not be taken back: the media they
    /// name must stay, as a queued request may still need it.
    pub(super) rows_left: bool,
}

/// Changed for Dirac: the rows a media or gallery request writes, recorded
/// before each write, so that they can be taken back when a later one
/// fails.
#[derive(Default)]
struct MediaRows {
    requests: Vec<OwnedTransactionId>,
    dependents: Vec<ChildTransactionId>,
    #[cfg(any(test, feature = "testing"))]
    fail_at: Option<usize>,
}

impl MediaRows {
    #[cfg(any(test, feature = "testing"))]
    fn check(&self) -> Result<(), RoomSendQueueStorageError> {
        if self.fail_at == Some(self.requests.len() + self.dependents.len()) {
            return Err(StoreError::Backend("a write failed, as the test asked".into()).into());
        }
        Ok(())
    }

    #[cfg(not(any(test, feature = "testing")))]
    fn check(&self) -> Result<(), RoomSendQueueStorageError> {
        Ok(())
    }

    fn request(&mut self, txn: &TransactionId) -> Result<(), RoomSendQueueStorageError> {
        self.check()?;
        self.requests.push(txn.to_owned());
        Ok(())
    }

    fn dependent(&mut self, txn: &ChildTransactionId) -> Result<(), RoomSendQueueStorageError> {
        self.check()?;
        self.dependents.push(txn.clone());
        Ok(())
    }

    /// Removes every recorded row, the dependents first. Says whether all
    /// of them are gone (a row that was never written counts as gone).
    async fn take_back(&self, store: &DynStateStore, room_id: &RoomId) -> bool {
        let mut all = true;
        for txn in self.dependents.iter().rev() {
            if let Err(error) = store.remove_dependent_queued_request(room_id, txn).await {
                warn!(?error, "could not take back a dependent request of a failed attachment");
                all = false;
            }
        }
        for txn in self.requests.iter().rev() {
            if let Err(error) = store.remove_send_queue_request(room_id, txn).await {
                warn!(?error, "could not take back a request of a failed attachment");
                all = false;
            }
        }
        all
    }
}

impl QueueStorage {
    /// Default priority for a queued request.
    const LOW_PRIORITY: usize = 0;

    /// High priority for a queued request that must be handled before others.
    const HIGH_PRIORITY: usize = 10;

    /// Create a new queue for queuing requests to be sent later.
    fn new(client: WeakClient, room: OwnedRoomId, taken_back: Arc<TakenBack>) -> Self {
        Self {
            room_id: room,
            taken_back,
            store: StoreLock { client, being_sent: Default::default() },
            thumbnail_file_sizes: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            fail_media_write: Default::default(),
            needs_sweep: Arc::new(AtomicBool::new(true)),
            aside: Arc::new(SyncMutex::new(Aside { requests: Vec::new(), due: true, passed: 0 })),
            unsent: Default::default(),
            tried: Default::default(),
            edit_left: Default::default(),
            asked_until: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            fail_sweeps: Default::default(),
        }
    }

    /// Changed for Dirac: what records the rows of a media or gallery
    /// request.
    fn media_rows(&self) -> MediaRows {
        MediaRows {
            #[cfg(any(test, feature = "testing"))]
            fail_at: self.fail_media_write.lock().take(),
            ..Default::default()
        }
    }

    /// Push a new event to be sent in the queue, with a default priority of 0.
    ///
    /// Returns the transaction id chosen to identify the request.
    async fn push(
        &self,
        request: QueuedRequestKind,
        created_at: MilliSecondsSinceUnixEpoch,
        transaction_id: Option<OwnedTransactionId>,
    ) -> Result<OwnedTransactionId, RoomSendQueueStorageError> {
        let transaction_id = transaction_id.unwrap_or_else(TransactionId::new);

        let guard = self.store.lock().await;
        let client = guard.client()?;
        let store = client.state_store();
        // Added for Dirac: one handed over again is not taken back any more.
        // Before it is in the queue, which would leave it out at the next start.
        self.taken_back.read(store).await;
        if self.taken_back.has(&self.room_id, &transaction_id) {
            self.taken_back.forget(&self.room_id, &transaction_id);
            self.taken_back.save(store).await;
        }
        store
            .save_send_queue_request(
                &self.room_id,
                transaction_id.clone(),
                created_at,
                request,
                Self::LOW_PRIORITY,
            )
            .await?;
        self.unsent.lock().insert(transaction_id.clone());

        Ok(transaction_id)
    }

    /// Peeks the next request to be sent, marking it as being sent.
    ///
    /// It is required to call [`Self::mark_as_sent`] after it's been
    /// effectively sent.
    async fn peek_next_to_send(
        &self,
    ) -> Result<Option<(QueuedRequest, Option<oneshot::Receiver<()>>)>, RoomSendQueueStorageError>
    {
        let mut guard = self.store.lock().await;
        let client = guard.client()?;
        let queued_requests = client.state_store().load_send_queue_requests(&self.room_id).await?;

        // Changed for Dirac: an attachment that can never be sent must not
        // hold up what was queued after it. Looked for at start, and when the
        // head cannot be sent, not at every pick: the look reads all the
        // room's rows.
        let next = |queued: &[QueuedRequest]| self.aside.lock().next(queued).cloned();
        let mut request = next(&queued_requests);
        let head_stuck = request.as_ref().is_some_and(|queued| queued.is_wedged());
        if head_stuck || self.needs_sweep.load(Ordering::SeqCst) {
            let being_sent = guard.being_sent.as_ref().map(|info| &*info.transaction_id);
            match self.remove_broken_media(&client, being_sent).await {
                Ok(removed) => {
                    if removed {
                        request = next(
                            &client.state_store().load_send_queue_requests(&self.room_id).await?,
                        );
                    }
                }
                // A head that may be one of them is not left parked on a
                // store error: the sending task tries again after a pause.
                Err(error) if head_stuck => return Err(error),
                Err(_) => {}
            }
        }

        // Only ever consider the head of the queue: requests must be sent in
        // the order they were queued, so a wedged request (which failed to be
        // sent with an unrecoverable error) blocks all the requests queued
        // after it. Otherwise, messages would be sent out of order, until the
        // wedged request is either manually unwedged or removed (both of which
        // will wake up the sending task).
        // Changed for Dirac: what was set aside is out of that order.
        if let Some(request) = request.filter(|queued| !queued.is_wedged()) {
            let (cancel_upload_tx, cancel_upload_rx) =
                if matches!(request.kind, QueuedRequestKind::MediaUpload { .. }) {
                    let (tx, rx) = oneshot::channel();
                    (Some(tx), Some(rx))
                } else {
                    Default::default()
                };

            let prev = guard.being_sent.replace(BeingSentInfo {
                transaction_id: request.transaction_id.clone(),
                cancel_upload: cancel_upload_tx,
            });

            if let Some(prev) = prev {
                error!(
                    prev_txn = ?prev.transaction_id,
                    "a previous request was still active while picking a new one"
                );
            }

            Ok(Some((request, cancel_upload_rx)))
        } else {
            Ok(None)
        }
    }

    /// Changed for Dirac: removes the rows of attachments that can never be
    /// sent, with their media: an upload whose event is gone (no request
    /// finishes it), and a request of an attachment whose parent is gone
    /// without having been sent. A crash or a failed removal while an
    /// attachment was being queued or taken back leaves such rows; nobody
    /// sees them, and an upload among them would hold up the room's later
    /// messages. Whoever queued the attachment still has it if it was not
    /// queued whole, and hands it over again.
    ///
    /// To be called with the store lock held, so that no attachment is
    /// being queued meanwhile. Leaves alone the request being sent.
    ///
    /// Returns whether rows were removed. On a store error, the look is
    /// marked as still needed, and the rows it could remove are gone.
    async fn remove_broken_media(
        &self,
        client: &Client,
        being_sent: Option<&TransactionId>,
    ) -> Result<bool, RoomSendQueueStorageError> {
        self.needs_sweep.store(true, Ordering::SeqCst);
        #[cfg(any(test, feature = "testing"))]
        {
            let failing = self.fail_sweeps.load(Ordering::SeqCst);
            if failing > 0 {
                self.fail_sweeps.store(failing - 1, Ordering::SeqCst);
                return Err(StoreError::Backend("a look failed, as the test asked".into()).into());
            }
        }
        let store = client.state_store();
        let (requests, dependents) = futures_util::try_join!(
            store.load_send_queue_requests(&self.room_id),
            store.load_dependent_queued_requests(&self.room_id),
        )
        .inspect_err(|error| {
            warn!(?error, "could not look for attachments that can never be sent");
        })?;

        // Rows found broken make those that rely on them broken in turn.
        let mut broken_requests: HashSet<OwnedTransactionId> = HashSet::new();
        let mut broken_dependents: HashSet<OwnedTransactionId> = HashSet::new();
        loop {
            let (new_requests, new_dependents) = {
                let present: HashSet<&TransactionId> = requests
                    .iter()
                    .map(|request| &*request.transaction_id)
                    .filter(|txn| !broken_requests.contains(*txn))
                    .chain(
                        dependents
                            .iter()
                            .map(|dependent| &*dependent.own_transaction_id)
                            .filter(|txn| !broken_dependents.contains(*txn)),
                    )
                    .collect();
                let parent_gone = |dependent: &DependentQueuedRequest| {
                    dependent.parent_key.is_none()
                        && !present.contains(&*dependent.parent_transaction_id)
                };

                let new_requests: Vec<OwnedTransactionId> = requests
                    .iter()
                    .filter(|request| {
                        !broken_requests.contains(&request.transaction_id)
                            && being_sent != Some(&*request.transaction_id)
                            && matches!(
                                &request.kind,
                                QueuedRequestKind::MediaUpload { related_to, .. }
                                    if !present.contains(&**related_to)
                            )
                    })
                    .map(|request| request.transaction_id.clone())
                    .collect();
                let new_dependents: Vec<OwnedTransactionId> = dependents
                    .iter()
                    .filter(|dependent| {
                        !broken_dependents.contains(&*dependent.own_transaction_id)
                            && match &dependent.kind {
                                DependentQueuedRequestKind::UploadFileOrThumbnail {
                                    related_to,
                                    ..
                                } => !present.contains(&**related_to) || parent_gone(dependent),
                                DependentQueuedRequestKind::FinishUpload { .. } => {
                                    parent_gone(dependent)
                                }
                                #[cfg(feature = "unstable-msc4274")]
                                DependentQueuedRequestKind::FinishGallery { .. } => {
                                    parent_gone(dependent)
                                }
                                _ => false,
                            }
                    })
                    .map(|dependent| (*dependent.own_transaction_id).to_owned())
                    .collect();
                (new_requests, new_dependents)
            };
            if new_requests.is_empty() && new_dependents.is_empty() {
                break;
            }
            broken_requests.extend(new_requests);
            broken_dependents.extend(new_dependents);
        }
        if broken_requests.is_empty() && broken_dependents.is_empty() {
            self.needs_sweep.store(false, Ordering::SeqCst);
            return Ok(false);
        }
        warn!(
            requests = broken_requests.len(),
            dependents = broken_dependents.len(),
            "removing the rows of attachments that can never be sent"
        );

        // The media of a row goes once the row is gone.
        let mut media = Vec::new();
        let mut removed = false;
        let mut failure = None;
        for dependent in &dependents {
            if !broken_dependents.contains(&*dependent.own_transaction_id) {
                continue;
            }
            match store
                .remove_dependent_queued_request(&self.room_id, &dependent.own_transaction_id)
                .await
            {
                Ok(_) => {
                    removed = true;
                    if let DependentQueuedRequestKind::UploadFileOrThumbnail { cache_key, .. } =
                        &dependent.kind
                    {
                        media.push(cache_key.clone());
                    }
                }
                Err(error) => {
                    warn!(?error, "could not remove a row of a broken attachment");
                    failure = Some(error);
                }
            }
        }
        for request in &requests {
            if !broken_requests.contains(&request.transaction_id) {
                continue;
            }
            match store.remove_send_queue_request(&self.room_id, &request.transaction_id).await {
                Ok(_) => {
                    removed = true;
                    if let QueuedRequestKind::MediaUpload { cache_key, .. } = &request.kind {
                        media.push(cache_key.clone());
                    }
                }
                Err(error) => {
                    warn!(?error, "could not remove a row of a broken attachment");
                    failure = Some(error);
                }
            }
        }
        // The media is only a copy kept for the upload: a failure to remove
        // it leaves the look done.
        if !media.is_empty() {
            match client.media_store().lock().await {
                Ok(media_store) => {
                    for request in &media {
                        if let Err(error) = media_store.remove_media_content(request).await {
                            warn!(?error, "could not remove the media of a broken attachment");
                        }
                    }
                }
                Err(error) => warn!(?error, "could not remove the media of a broken attachment"),
            }
        }
        if let Some(error) = failure {
            return Err(error.into());
        }
        self.needs_sweep.store(false, Ordering::SeqCst);
        Ok(removed)
    }

    /// Marks a request popped with [`Self::peek_next_to_send`] and identified
    /// with the given transaction id as not being sent anymore, so it can be
    /// removed from the queue later.
    async fn mark_as_not_being_sent(&self, transaction_id: &TransactionId) {
        let was_being_sent = self.store.lock().await.being_sent.take();

        let prev_txn = was_being_sent.as_ref().map(|info| info.transaction_id.as_ref());
        if prev_txn != Some(transaction_id) {
            error!(prev_txn = ?prev_txn, "previous active request didn't match that we expect (after transient error)");
        }
    }

    /// Added for Dirac: puts a reaction, a deletion or a vote that failed
    /// behind the rest.
    fn set_aside(&self, transaction_id: &TransactionId) {
        let mut aside = self.aside.lock();
        aside.requests.retain(|txn| txn != transaction_id);
        aside.requests.push(transaction_id.to_owned());
        aside.due = false;
    }

    /// Marks a request popped with [`Self::peek_next_to_send`] and identified
    /// with the given transaction id as being wedged (and not being sent
    /// anymore), so it can be removed from the queue later.
    async fn mark_as_wedged(
        &self,
        transaction_id: &TransactionId,
        reason: QueueWedgeError,
    ) -> Result<(), RoomSendQueueStorageError> {
        // Keep the lock until we're done touching the storage.
        let mut guard = self.store.lock().await;
        let was_being_sent = guard.being_sent.take();

        let prev_txn = was_being_sent.as_ref().map(|info| info.transaction_id.as_ref());
        if prev_txn != Some(transaction_id) {
            error!(
                ?prev_txn,
                "previous active request didn't match that we expect (after permanent error)",
            );
        }
        self.aside.lock().requests.retain(|txn| txn != transaction_id);

        Ok(guard
            .client()?
            .state_store()
            .update_send_queue_request_status(&self.room_id, transaction_id, Some(reason))
            .await?)
    }

    /// Marks a request identified with the given transaction id as being now
    /// unwedged and adds it back to the queue.
    async fn mark_as_unwedged(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<(), RoomSendQueueStorageError> {
        Ok(self
            .store
            .lock()
            .await
            .client()?
            .state_store()
            .update_send_queue_request_status(&self.room_id, transaction_id, None)
            .await?)
    }

    /// Added for Dirac: marks those of these requests that are queued as
    /// given up on, whatever they were, unless one is being sent. What only
    /// waits to be queued, as the upload before it is over, is queued first.
    /// Says whether any was marked.
    async fn give_up(
        &self,
        transaction_ids: &[&TransactionId],
    ) -> Result<bool, RoomSendQueueStorageError> {
        let guard = self.store.lock().await;
        let being_sent = guard.being_sent.as_ref().map(|info| info.transaction_id.as_ref());
        if being_sent.is_some_and(|txn| transaction_ids.contains(&txn)) {
            return Ok(false);
        }
        let client = guard.client()?;
        let store = client.state_store();
        self.apply_dependents(
            &client,
            being_sent,
            Some(transaction_ids),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .await?;
        let reason = QueueWedgeError::GenericApiError { msg: GIVEN_UP.to_owned() };
        let mut marked = false;
        for request in store.load_send_queue_requests(&self.room_id).await? {
            if transaction_ids.contains(&&*request.transaction_id) {
                store
                    .update_send_queue_request_status(
                        &self.room_id,
                        &request.transaction_id,
                        Some(reason.clone()),
                    )
                    .await?;
                marked = true;
            }
        }
        Ok(marked)
    }

    /// Added for Dirac: removes a request that failed for good, or with
    /// `queued` also one that would be tried again, unless it is being sent.
    /// Never one that only waits for a new sign-in or for the room's
    /// encryption. Looked at and removed under the queue's lock. Says whether
    /// it was removed.
    async fn remove_given_up(
        &self,
        transaction_id: &TransactionId,
        queued: bool,
    ) -> Result<bool, RoomSendQueueStorageError> {
        let guard = self.store.lock().await;
        let being_sent = guard.being_sent.as_ref().map(|info| info.transaction_id.as_ref())
            == Some(transaction_id);
        let client = guard.client()?;
        let store = client.state_store();
        let requests = store.load_send_queue_requests(&self.room_id).await?;
        let given_up = requests.iter().any(|request| {
            request.transaction_id == *transaction_id
                && match &request.error {
                    None => queued && !being_sent,
                    Some(
                        QueueWedgeError::ExpiredAccessToken
                        | QueueWedgeError::EncryptionHeld { .. },
                    ) => false,
                    Some(_) => true,
                }
        });
        let removed =
            given_up && store.remove_send_queue_request(&self.room_id, transaction_id).await?;
        if removed {
            self.unsent.lock().remove(transaction_id);
            self.tried.lock().remove(transaction_id);
        }
        Ok(removed)
    }

    /// The transaction ids of the requests that were wedged because the
    /// access token had been rejected.
    async fn requests_with_expired_token(
        &self,
    ) -> Result<Vec<OwnedTransactionId>, RoomSendQueueStorageError> {
        Ok(self
            .store
            .lock()
            .await
            .client()?
            .state_store()
            .load_send_queue_requests(&self.room_id)
            .await?
            .into_iter()
            .filter(|request| matches!(request.error, Some(QueueWedgeError::ExpiredAccessToken)))
            .map(|request| request.transaction_id)
            .collect())
    }

    /// Marks a request pushed with [`Self::push`] and identified with the given
    /// transaction id as sent, by removing it from the local queue.
    async fn mark_as_sent(
        &self,
        transaction_id: &TransactionId,
        parent_key: SentRequestKey,
    ) -> Result<(), RoomSendQueueStorageError> {
        // Keep the lock until we're done touching the storage.
        let mut guard = self.store.lock().await;
        let was_being_sent = guard.being_sent.take();

        let prev_txn = was_being_sent.as_ref().map(|info| info.transaction_id.as_ref());
        if prev_txn != Some(transaction_id) {
            error!(
                ?prev_txn,
                "previous active request didn't match that we expect (after successful send)",
            );
        }

        let client = guard.client()?;
        let store = client.state_store();

        // Update all dependent requests.
        store
            .mark_dependent_queued_requests_as_ready(&self.room_id, transaction_id, parent_key)
            .await?;

        let removed = store.remove_send_queue_request(&self.room_id, transaction_id).await?;

        if !removed {
            warn!(txn_id = %transaction_id, "request marked as sent was missing from storage");
        }

        self.tried.lock().remove(transaction_id);
        self.thumbnail_file_sizes.lock().remove(transaction_id);

        Ok(())
    }

    /// Added for Dirac: marks the events as sent that failed for good and that a
    /// sync brought all the same: an earlier try had arrived. What waits for
    /// them can go.
    async fn settle_arrived(
        &self,
        new_updates: &mut Vec<RoomSendQueueUpdate>,
    ) -> Result<(), RoomSendQueueStorageError> {
        let arrived = |(txn, event_id): (&OwnedTransactionId, &Option<OwnedEventId>)| {
            event_id.clone().map(|event_id| (txn.clone(), event_id))
        };
        let arrived: HashMap<_, _> = self.tried.lock().iter().filter_map(arrived).collect();
        let any_taken_back = self.taken_back.has_any(&self.room_id);
        if arrived.is_empty() && !any_taken_back {
            return Ok(());
        }
        let guard = self.store.lock().await;
        let client = guard.client()?;
        let store = client.state_store();
        if any_taken_back {
            self.remove_taken_back(store).await?;
        }
        let dependents = store.load_dependent_queued_requests(&self.room_id).await?;
        for request in store.load_send_queue_requests(&self.room_id).await? {
            let transaction_id = request.transaction_id.clone();
            let Some(event_id) = arrived.get(&transaction_id) else { continue };
            // One that is still tried is answered with the event, unless the
            // user took it back: its redaction goes by the event's ID.
            let taken_back = dependents.iter().any(|dependent| {
                dependent.parent_transaction_id == transaction_id
                    && matches!(
                        dependent.kind,
                        DependentQueuedRequestKind::RedactEventWithReason { .. }
                    )
            });
            let Some(content) = request.as_event().filter(|_| request.is_wedged() || taken_back)
            else {
                continue;
            };
            self.mark_as_arrived(store, &transaction_id, content, event_id.clone()).await?;
            store.remove_send_queue_request(&self.room_id, &transaction_id).await?;
            self.tried.lock().remove(&transaction_id);
            self.thumbnail_file_sizes.lock().remove(&transaction_id);
            new_updates.push(RoomSendQueueUpdate::SentEvent {
                transaction_id,
                event_id: event_id.clone(),
            });
        }
        Ok(())
    }

    /// Added for Dirac: removes the events the user took back that are still in
    /// the queue, as the app closed before they were removed. Those whose
    /// redaction waits are left to it.
    async fn remove_taken_back(
        &self,
        store: &DynStateStore,
    ) -> Result<(), RoomSendQueueStorageError> {
        let mut dependents = None;
        for request in store.load_send_queue_requests(&self.room_id).await? {
            let transaction_id = &request.transaction_id;
            if !self.taken_back.has(&self.room_id, transaction_id) {
                continue;
            }
            if dependents.is_none() {
                dependents = Some(store.load_dependent_queued_requests(&self.room_id).await?);
            }
            let of_it = dependents.iter().flatten();
            let of_it = of_it.filter(|it| it.parent_transaction_id == *transaction_id);
            if of_it.clone().any(|it| {
                matches!(it.kind, DependentQueuedRequestKind::RedactEventWithReason { .. })
            }) {
                continue;
            }
            for dependent in of_it {
                store
                    .remove_dependent_queued_request(&self.room_id, &dependent.own_transaction_id)
                    .await?;
            }
            store.remove_send_queue_request(&self.room_id, transaction_id).await?;
        }
        Ok(())
    }

    /// Added for Dirac: whether a redaction of the event is queued.
    async fn is_redacting(&self, event_id: &EventId) -> bool {
        let Ok(client) = self.store.lock().await.client() else { return false };
        let queued = client.state_store().load_send_queue_requests(&self.room_id).await;
        queued.unwrap_or_default().iter().any(|request| match &request.kind {
            QueuedRequestKind::Redaction { redacts, .. } => redacts == event_id,
            _ => false,
        })
    }

    /// Added for Dirac: puts an event of the queue on the list of what was
    /// taken back, unless a sync brought it already: returns whether it did. The
    /// caller then saves its redaction, and the list after that.
    async fn note_taken_back(
        &self,
        store: &DynStateStore,
        transaction_id: &TransactionId,
        reason: Option<String>,
    ) -> bool {
        // Noted before `tried` is read, as a sync does it the other way around:
        // one of the two sees the other.
        self.taken_back.note(store, &self.room_id, transaction_id, reason).await;
        let arrived = self.tried.lock().get(transaction_id).is_some_and(Option::is_some);
        arrived && self.taken_back.forget_unredacted(&self.room_id, transaction_id)
    }

    /// Added for Dirac: removes a request the user took back. An event that the
    /// homeserver may have is not sent again only to be redacted: it is once a
    /// sync gives it back (see [`RoomSendQueue::take_out_deleted`]). Not a
    /// redaction: that one did what it was for.
    ///
    /// One that a sync brought already stays, to be redacted by its event ID.
    async fn remove_deleted(
        &self,
        store: &DynStateStore,
        transaction_id: &TransactionId,
        reason: Option<String>,
    ) -> Result<Deletion, RoomSendQueueStorageError> {
        let may_have_left = !self.unsent.lock().contains(transaction_id);
        let comes_back = may_have_left
            && store.load_send_queue_requests(&self.room_id).await?.iter().any(|request| {
                request.transaction_id == *transaction_id && request.as_event().is_some()
            });
        if !comes_back {
            // It did not leave while it was being sent, after all.
            if !may_have_left {
                self.taken_back.forget(&self.room_id, transaction_id);
                self.taken_back.save(store).await;
            }
        } else if self.note_taken_back(store, transaction_id, reason).await {
            return Ok(Deletion::Arrived);
        }
        let removed = store.remove_send_queue_request(&self.room_id, transaction_id).await?;
        self.unsent.lock().remove(transaction_id);
        self.tried.lock().remove(transaction_id);
        Ok(if removed { Deletion::Removed } else { Deletion::NotFound })
    }

    /// Added for Dirac: removes a reaction the homeserver has already. It may
    /// have it from an earlier try, so the one a sync brings stays, unless the
    /// user took it back while it was being sent. Then it is not removed if a
    /// sync brought it meanwhile: [`Self::settle_arrived`] does the rest.
    async fn remove_duplicate(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<bool, RoomSendQueueStorageError> {
        let guard = self.store.lock().await;
        let client = guard.client()?;
        let store = client.state_store();
        for dependent in store.load_dependent_queued_requests(&self.room_id).await? {
            if dependent.parent_transaction_id == transaction_id
                && let DependentQueuedRequestKind::RedactEventWithReason { reason } = dependent.kind
            {
                let deletion = self.remove_deleted(store, transaction_id, reason).await?;
                return Ok(matches!(deletion, Deletion::Removed));
            }
        }
        let removed = store.remove_send_queue_request(&self.room_id, transaction_id).await?;
        self.unsent.lock().remove(transaction_id);
        self.tried.lock().remove(transaction_id);
        Ok(removed)
    }

    /// Added for Dirac: saves the redaction of an event that is still in the
    /// queue, with its event ID if a sync brought it already: only this run
    /// knows that ID.
    async fn save_redaction(
        &self,
        store: &DynStateStore,
        transaction_id: &TransactionId,
        reason: Option<String>,
    ) -> Result<(), RoomSendQueueStorageError> {
        store
            .save_dependent_queued_request(
                &self.room_id,
                transaction_id,
                ChildTransactionId::new(),
                MilliSecondsSinceUnixEpoch::now(),
                DependentQueuedRequestKind::RedactEventWithReason { reason },
            )
            .await?;
        let arrived = self.tried.lock().get(transaction_id).cloned().flatten();
        let Some(event_id) = arrived else { return Ok(()) };
        for request in store.load_send_queue_requests(&self.room_id).await? {
            if request.transaction_id == transaction_id
                && let Some(content) = request.as_event()
            {
                self.mark_as_arrived(store, transaction_id, content, event_id.clone()).await?;
            }
        }
        Ok(())
    }

    /// Added for Dirac: readies what waits for an event that a sync brought.
    async fn mark_as_arrived(
        &self,
        store: &DynStateStore,
        transaction_id: &TransactionId,
        content: &SerializableEventContent,
        event_id: OwnedEventId,
    ) -> Result<(), RoomSendQueueStorageError> {
        let (event, event_type) = content.raw();
        let parent_key = SentRequestKey::Event {
            event_id,
            event: event.clone(),
            event_type: event_type.to_owned(),
        };
        store
            .mark_dependent_queued_requests_as_ready(&self.room_id, transaction_id, parent_key)
            .await?;
        Ok(())
    }

    /// Cancel a sending command for an event that has been sent with
    /// [`Self::push`] with the given transaction id.
    ///
    /// Returns whether the given transaction has been effectively removed. If
    /// false, this either means that the transaction id was unrelated to this
    /// queue, or that the request was sent before we cancelled it.
    ///
    /// If the request is being sent, the event is redacted once it's sent and
    /// `true` is returned when `redact_if_being_sent` is set; otherwise nothing
    /// changes and `false` is returned.
    async fn cancel_event(
        &self,
        transaction_id: &TransactionId,
        reason: Option<String>,
        redact_if_being_sent: bool,
    ) -> Result<bool, RoomSendQueueStorageError> {
        let guard = self.store.lock().await;

        if guard.being_sent.as_ref().map(|info| info.transaction_id.as_ref())
            == Some(transaction_id)
        {
            if !redact_if_being_sent {
                return Ok(false);
            }

            // Save the intent to redact the event.
            let client = guard.client()?;
            let store = client.state_store();
            // Added for Dirac: a sync may bring it before the answer, or the
            // answer may never come. Noted first: should the app close in
            // between, that alone is enough.
            let is_event = store.load_send_queue_requests(&self.room_id).await?.iter().any(
                |request| request.transaction_id == transaction_id && request.as_event().is_some(),
            );
            if is_event {
                self.note_taken_back(store, transaction_id, reason.clone()).await;
            }
            let saved = self.save_redaction(store, transaction_id, reason).await;
            if saved.is_err() {
                self.taken_back.forget(&self.room_id, transaction_id);
            }
            self.taken_back.save(store).await;
            saved?;

            return Ok(true);
        }

        let client = guard.client()?;
        let store = client.state_store();
        let removed = match self.remove_deleted(store, transaction_id, reason.clone()).await? {
            Deletion::Removed => true,
            Deletion::NotFound => false,
            // Added for Dirac: redacted by its event ID when the queue goes on,
            // also when that is after a restart.
            Deletion::Arrived => {
                self.save_redaction(store, transaction_id, reason).await?;
                self.taken_back.save(store).await;
                store.remove_send_queue_request(&self.room_id, transaction_id).await?;
                self.unsent.lock().remove(transaction_id);
                self.tried.lock().remove(transaction_id);
                self.thumbnail_file_sizes.lock().remove(transaction_id);
                return Ok(true);
            }
        };
        // Added for Dirac: an edit that was to follow it has nothing to edit.
        for dependent in store.load_dependent_queued_requests(&self.room_id).await? {
            if dependent.parent_transaction_id == transaction_id
                && dependent.parent_key.is_none()
                && matches!(dependent.kind, DependentQueuedRequestKind::EditEvent { .. })
            {
                store
                    .remove_dependent_queued_request(&self.room_id, &dependent.own_transaction_id)
                    .await?;
            }
        }

        self.thumbnail_file_sizes.lock().remove(transaction_id);

        Ok(removed)
    }

    /// Replace an event that has been sent with [`Self::push`] with the given
    /// transaction id, before it's been actually sent.
    ///
    /// Returns the new content of the local echo, with the extra content the
    /// event was queued with, if the given transaction has been effectively
    /// edited. If `None`, this either means that the transaction id was
    /// unrelated to this queue, or that the request was sent before we edited
    /// it.
    ///
    /// Changed for Dirac: if the request is being sent, or may have reached the
    /// homeserver before, the edit is sent once it's sent, and the new content
    /// is returned, when `may_follow` is set; otherwise nothing changes and
    /// `None` is returned.
    async fn replace_event(
        &self,
        transaction_id: &TransactionId,
        serializable: SerializableEventContent,
        may_follow: bool,
        keep_extra_content: bool,
    ) -> Result<Option<SerializableEventContent>, RoomSendQueueStorageError> {
        let guard = self.store.lock().await;
        let client = guard.client()?;
        let store = client.state_store();

        // Only an event the user composed has content to replace: a redaction
        // or a reaction has nothing to put the new content into.
        let Some(request) =
            store.load_send_queue_requests(&self.room_id).await?.into_iter().find(|request| {
                request.transaction_id == transaction_id && is_own_event_request(request)
            })
        else {
            return Ok(None);
        };

        // Only the content is replaced: the extra content is stored apart
        // from it, and stays as it is. Changed for Dirac: so does what its
        // media went up as; and the extra content goes too where the new
        // content is all of what the event is to say (`keep_extra_content`).
        let given_up = request.error.as_ref().is_some_and(was_given_up);
        let refused = request.error.as_ref().is_some_and(was_refused);
        let mut kind = request.kind;
        let QueuedRequestKind::Event { content, extra_content, .. } = &mut kind else {
            return Ok(None);
        };

        if !keep_extra_content {
            *extra_content = None;
        }
        let extra_content = extra_content.clone();
        let local_echo = upload::merge_extra_content(serializable.clone(), extra_content.clone())?;

        // Changed for Dirac: an event with an edit waiting for it may have
        // reached the homeserver already (see
        // `try_apply_single_dependent_request`): a later edit waits behind
        // that one, as if the event were being sent.
        let edit_waits =
            store.load_dependent_queued_requests(&self.room_id).await?.iter().any(|dependent| {
                dependent.parent_transaction_id == transaction_id
                    && matches!(dependent.kind, DependentQueuedRequestKind::EditEvent { .. })
            });

        // Unless it is on its way, it says what the edit says whenever it goes,
        // never what it said before. If it may have reached the homeserver
        // earlier, which then keeps what came first, the edit follows it as
        // well.
        let being_sent = guard.being_sent.as_ref().map(|info| info.transaction_id.as_ref())
            == Some(transaction_id);
        let may_have_left = match refused {
            true => self.tried.lock().contains_key(transaction_id),
            false => !self.unsent.lock().contains(transaction_id),
        };
        let takes_it = !refused && !being_sent;

        if edit_waits || may_have_left || being_sent {
            if !may_follow {
                return Ok(None);
            }

            // Save the intent to edit the associated event.
            store
                .save_dependent_queued_request(
                    &self.room_id,
                    transaction_id,
                    ChildTransactionId::new(),
                    MilliSecondsSinceUnixEpoch::now(),
                    DependentQueuedRequestKind::EditEvent {
                        new_content: serializable.clone(),
                        extra_content,
                    },
                )
                .await?;
            // An edit by the user sends what failed again.
            if given_up {
                store.update_send_queue_request_status(&self.room_id, transaction_id, None).await?;
            }
            if !takes_it {
                return Ok(Some(local_echo));
            }
        }

        *content = serializable;

        let edited = store.update_send_queue_request(&self.room_id, transaction_id, kind).await?;

        Ok(edited.then_some(local_echo))
    }

    /// The sticky duration of the queued event `transaction_id`, if it is
    /// queued and sticky.
    #[cfg(feature = "unstable-msc4354")]
    async fn sticky_duration_of(
        &self,
        store: &DynStateStore,
        transaction_id: &TransactionId,
    ) -> Result<Option<StickyDurationMs>, RoomSendQueueStorageError> {
        let sticky_duration = store
            .load_send_queue_requests(&self.room_id)
            .await?
            .into_iter()
            .find(|request| request.transaction_id == *transaction_id)
            .and_then(|request| match request.kind {
                QueuedRequestKind::Event { sticky_duration, .. } => sticky_duration,
                _ => None,
            });

        Ok(sticky_duration)
    }

    /// Changed for Dirac: what the media of the queued event went up as, kept
    /// through an edit of it.
    async fn local_media_of(
        &self,
        store: &DynStateStore,
        transaction_id: &TransactionId,
    ) -> Result<LocalMediaStatus, RoomSendQueueStorageError> {
        Ok(store
            .load_send_queue_requests(&self.room_id)
            .await?
            .into_iter()
            .find(|request| request.transaction_id == *transaction_id)
            .and_then(|request| match request.kind {
                QueuedRequestKind::Event { local_media, .. } => Some(local_media),
                _ => None,
            })
            .unwrap_or(LocalMediaStatus::Unknown))
    }

    /// Push requests (and dependents) to upload a media.
    ///
    /// See the module-level description for details of the whole processus.
    #[allow(clippy::too_many_arguments)]
    async fn push_media(
        &self,
        event: RoomMessageEventContent,
        content_type: Mime,
        send_event_txn: OwnedTransactionId,
        created_at: MilliSecondsSinceUnixEpoch,
        upload_file_txn: OwnedTransactionId,
        file_media_request: MediaRequestParameters,
        thumbnail: Option<QueueThumbnailInfo>,
        extra_content: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<(), PushMediaError> {
        let guard = self.store.lock().await;
        let client = guard.client().map_err(|error| PushMediaError { error, rows_left: false })?;
        let store = client.state_store();

        // There's only a single media to be sent, so it has at most one
        // thumbnail.
        let thumbnail_file_sizes = vec![thumbnail.as_ref().map(|t| t.file_size)];

        // Changed for Dirac: a failed write takes back the rows written
        // before it, so that no request is left without the others.
        let mut rows = self.media_rows();
        let written = async {
            let thumbnail_info = self
                .push_thumbnail_and_media_uploads(
                    store,
                    &mut rows,
                    &content_type,
                    send_event_txn.clone(),
                    created_at,
                    upload_file_txn.clone(),
                    file_media_request,
                    thumbnail,
                )
                .await?;

            // Push the dependent request for the event itself.
            let send_event_child: ChildTransactionId = send_event_txn.clone().into();
            rows.dependent(&send_event_child)?;
            store
                .save_dependent_queued_request(
                    &self.room_id,
                    &upload_file_txn,
                    send_event_child,
                    created_at,
                    DependentQueuedRequestKind::FinishUpload {
                        local_echo: Box::new(event),
                        file_upload: upload_file_txn.clone(),
                        thumbnail_info,
                        extra_content,
                    },
                )
                .await?;
            Ok::<_, RoomSendQueueStorageError>(())
        }
        .await;
        if let Err(error) = written {
            let rows_left = !rows.take_back(store, &self.room_id).await;
            if rows_left {
                // Changed for Dirac: looked for, and removed, before the next
                // pick.
                self.needs_sweep.store(true, Ordering::SeqCst);
            }
            return Err(PushMediaError { error, rows_left });
        }

        self.thumbnail_file_sizes.lock().insert(send_event_txn, thumbnail_file_sizes);

        Ok(())
    }

    /// Push requests (and dependents) to upload a gallery.
    ///
    /// See the module-level description for details of the whole processus.
    #[cfg(feature = "unstable-msc4274")]
    #[allow(clippy::too_many_arguments)]
    async fn push_gallery(
        &self,
        event: RoomMessageEventContent,
        send_event_txn: OwnedTransactionId,
        created_at: MilliSecondsSinceUnixEpoch,
        item_queue_infos: Vec<GalleryItemQueueInfo>,
        extra_content: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<(), PushMediaError> {
        let guard = self.store.lock().await;
        let client = guard.client().map_err(|error| PushMediaError { error, rows_left: false })?;
        let store = client.state_store();

        let Some((first, rest)) = item_queue_infos.split_first() else {
            return Ok(());
        };

        // Changed for Dirac: a failed write takes back the rows written
        // before it, so that no request is left without the others.
        let mut rows = self.media_rows();
        let written = async {
            let mut finish_item_infos = Vec::with_capacity(item_queue_infos.len());
            let mut thumbnail_file_sizes = Vec::with_capacity(item_queue_infos.len());

            let GalleryItemQueueInfo {
                content_type,
                upload_file_txn,
                file_media_request,
                thumbnail,
                extra_content: item_extra_content,
            } = first;

            let thumbnail_info = self
                .push_thumbnail_and_media_uploads(
                    store,
                    &mut rows,
                    content_type,
                    send_event_txn.clone(),
                    created_at,
                    upload_file_txn.clone(),
                    file_media_request.clone(),
                    thumbnail.clone(),
                )
                .await?;

            finish_item_infos.push(FinishGalleryItemInfo {
                file_upload: upload_file_txn.clone(),
                thumbnail_info,
                extra_content: item_extra_content.clone(),
            });
            thumbnail_file_sizes.push(thumbnail.as_ref().map(|t| t.file_size));

            let mut last_upload_file_txn = upload_file_txn.clone();

            for item_queue_info in rest {
                let GalleryItemQueueInfo {
                    content_type,
                    upload_file_txn,
                    file_media_request,
                    thumbnail,
                    extra_content: item_extra_content,
                } = item_queue_info;

                let thumbnail_info = if let Some(QueueThumbnailInfo {
                    finish_upload_thumbnail_info: thumbnail_info,
                    media_request_parameters: thumbnail_media_request,
                    content_type: thumbnail_content_type,
                    ..
                }) = thumbnail
                {
                    let upload_thumbnail_txn = thumbnail_info.txn.clone();

                    // Save the thumbnail upload request as a dependent request of
                    // the last file upload.
                    let upload_thumbnail_child: ChildTransactionId =
                        upload_thumbnail_txn.clone().into();
                    rows.dependent(&upload_thumbnail_child)?;
                    store
                        .save_dependent_queued_request(
                            &self.room_id,
                            &last_upload_file_txn,
                            upload_thumbnail_child,
                            created_at,
                            DependentQueuedRequestKind::UploadFileOrThumbnail {
                                content_type: thumbnail_content_type.to_string(),
                                cache_key: thumbnail_media_request.clone(),
                                related_to: send_event_txn.clone(),
                                parent_is_thumbnail_upload: false,
                            },
                        )
                        .await?;

                    last_upload_file_txn = upload_thumbnail_txn;

                    Some(thumbnail_info)
                } else {
                    None
                };

                // Save the file upload as a dependent request of the previous
                // upload.
                let upload_file_child: ChildTransactionId = upload_file_txn.clone().into();
                rows.dependent(&upload_file_child)?;
                store
                    .save_dependent_queued_request(
                        &self.room_id,
                        &last_upload_file_txn,
                        upload_file_child,
                        created_at,
                        DependentQueuedRequestKind::UploadFileOrThumbnail {
                            content_type: content_type.to_string(),
                            cache_key: file_media_request.clone(),
                            related_to: send_event_txn.clone(),
                            parent_is_thumbnail_upload: thumbnail.is_some(),
                        },
                    )
                    .await?;

                finish_item_infos.push(FinishGalleryItemInfo {
                    file_upload: upload_file_txn.clone(),
                    thumbnail_info: thumbnail_info.cloned(),
                    extra_content: item_extra_content.clone(),
                });
                thumbnail_file_sizes.push(thumbnail.as_ref().map(|t| t.file_size));

                last_upload_file_txn = upload_file_txn.clone();
            }

            // Push the request for the event itself as a dependent request of the
            // last file upload.
            let send_event_child: ChildTransactionId = send_event_txn.clone().into();
            rows.dependent(&send_event_child)?;
            store
                .save_dependent_queued_request(
                    &self.room_id,
                    &last_upload_file_txn,
                    send_event_child,
                    created_at,
                    DependentQueuedRequestKind::FinishGallery {
                        local_echo: Box::new(event),
                        item_infos: finish_item_infos,
                        extra_content,
                    },
                )
                .await?;
            Ok::<_, RoomSendQueueStorageError>(thumbnail_file_sizes)
        }
        .await;
        let thumbnail_file_sizes = match written {
            Ok(sizes) => sizes,
            Err(error) => {
                let rows_left = !rows.take_back(store, &self.room_id).await;
                if rows_left {
                    // Changed for Dirac: looked for, and removed, before the next
                    // pick.
                    self.needs_sweep.store(true, Ordering::SeqCst);
                }
                return Err(PushMediaError { error, rows_left });
            }
        };

        self.thumbnail_file_sizes.lock().insert(send_event_txn, thumbnail_file_sizes);

        Ok(())
    }

    /// If a thumbnail exists, pushes a [`QueuedRequestKind::MediaUpload`] to
    /// upload it and a [`DependentQueuedRequestKind::UploadFileOrThumbnail`] to
    /// upload the media itself. Otherwise, pushes a
    /// [`QueuedRequestKind::MediaUpload`] to upload the media directly.
    #[allow(clippy::too_many_arguments)]
    async fn push_thumbnail_and_media_uploads(
        &self,
        store: &DynStateStore,
        rows: &mut MediaRows,
        content_type: &Mime,
        send_event_txn: OwnedTransactionId,
        created_at: MilliSecondsSinceUnixEpoch,
        upload_file_txn: OwnedTransactionId,
        file_media_request: MediaRequestParameters,
        thumbnail: Option<QueueThumbnailInfo>,
    ) -> Result<Option<FinishUploadThumbnailInfo>, RoomSendQueueStorageError> {
        if let Some(QueueThumbnailInfo {
            finish_upload_thumbnail_info: thumbnail_info,
            media_request_parameters: thumbnail_media_request,
            content_type: thumbnail_content_type,
            ..
        }) = thumbnail
        {
            let upload_thumbnail_txn = thumbnail_info.txn.clone();

            // Save the thumbnail upload request.
            rows.request(&upload_thumbnail_txn)?;
            store
                .save_send_queue_request(
                    &self.room_id,
                    upload_thumbnail_txn.clone(),
                    created_at,
                    QueuedRequestKind::MediaUpload {
                        content_type: thumbnail_content_type.to_string(),
                        cache_key: thumbnail_media_request,
                        thumbnail_source: None, // the thumbnail has no thumbnails :)
                        related_to: send_event_txn.clone(),
                        #[cfg(feature = "unstable-msc4274")]
                        accumulated: vec![],
                    },
                    Self::LOW_PRIORITY,
                )
                .await?;

            // Save the file upload request as a dependent request of the
            // thumbnail upload.
            let upload_file_child: ChildTransactionId = upload_file_txn.into();
            rows.dependent(&upload_file_child)?;
            store
                .save_dependent_queued_request(
                    &self.room_id,
                    &upload_thumbnail_txn,
                    upload_file_child,
                    created_at,
                    DependentQueuedRequestKind::UploadFileOrThumbnail {
                        content_type: content_type.to_string(),
                        cache_key: file_media_request,
                        related_to: send_event_txn,
                        parent_is_thumbnail_upload: true,
                    },
                )
                .await?;

            Ok(Some(thumbnail_info))
        } else {
            // Save the file upload as its own request, not a dependent one.
            rows.request(&upload_file_txn)?;
            store
                .save_send_queue_request(
                    &self.room_id,
                    upload_file_txn,
                    created_at,
                    QueuedRequestKind::MediaUpload {
                        content_type: content_type.to_string(),
                        cache_key: file_media_request,
                        thumbnail_source: None,
                        related_to: send_event_txn,
                        #[cfg(feature = "unstable-msc4274")]
                        accumulated: vec![],
                    },
                    Self::LOW_PRIORITY,
                )
                .await?;

            Ok(None)
        }
    }

    /// Reacts to the given local echo of an event.
    #[instrument(skip(self))]
    async fn react(
        &self,
        transaction_id: &TransactionId,
        key: String,
        created_at: MilliSecondsSinceUnixEpoch,
    ) -> Result<Option<ChildTransactionId>, RoomSendQueueStorageError> {
        let guard = self.store.lock().await;
        let client = guard.client()?;
        let store = client.state_store();

        let requests = store.load_send_queue_requests(&self.room_id).await?;

        // If the target event has been already sent, or isn't something that
        // can be reacted to in the first place, abort immediately.
        if !requests
            .iter()
            .any(|item| item.transaction_id == transaction_id && is_own_event_request(item))
        {
            // We didn't find it as a queued request; try to find it as a
            // dependent queued request.
            let dependent_requests = store.load_dependent_queued_requests(&self.room_id).await?;
            if !dependent_requests
                .into_iter()
                .filter_map(|item| item.is_own_event().then_some(item.own_transaction_id))
                .any(|child_txn| *child_txn == *transaction_id)
            {
                // We didn't find it as either a request or a dependent request,
                // abort.
                return Ok(None);
            }
        }

        // Record the dependent request.
        let reaction_txn_id = ChildTransactionId::new();
        store
            .save_dependent_queued_request(
                &self.room_id,
                transaction_id,
                reaction_txn_id.clone(),
                created_at,
                DependentQueuedRequestKind::ReactEvent { key },
            )
            .await?;

        Ok(Some(reaction_txn_id))
    }

    /// Returns a list of the local echoes, that is, all the requests that we're
    /// about to send but that haven't been sent yet (or are being sent).
    async fn local_echoes(
        &self,
        room: &RoomSendQueue,
    ) -> Result<Vec<LocalEcho>, RoomSendQueueStorageError> {
        let guard = self.store.lock().await;
        let client = guard.client()?;
        let store = client.state_store();

        let mut queued_requests = store.load_send_queue_requests(&self.room_id).await?;

        // Changed for Dirac: what can never be sent is not shown either. The
        // sending task may be parked behind it, so it is woken once it is
        // gone; a failed look is tried again at the next pick or read.
        let head_stuck = queued_requests.first().is_some_and(|queued| queued.is_wedged());
        if head_stuck || self.needs_sweep.load(Ordering::SeqCst) {
            let being_sent = guard.being_sent.as_ref().map(|info| &*info.transaction_id);
            if let Ok(true) = self.remove_broken_media(&client, being_sent).await {
                queued_requests = store.load_send_queue_requests(&self.room_id).await?;
                room.inner.notifier.notify_one();
            }
        }

        // Media upload requests aren't returned as echoes themselves (the media
        // event, represented as a dependent request, is), so carry their send
        // errors over to the dependent request's echo: a wedged upload wedges
        // the media event.
        let mut media_upload_errors: HashMap<OwnedTransactionId, QueueWedgeError> = queued_requests
            .iter()
            .filter_map(|queued| match queued.kind {
                QueuedRequestKind::MediaUpload { .. } => {
                    queued.error.clone().map(|error| (queued.transaction_id.clone(), error))
                }
                _ => None,
            })
            .collect();

        let mut dependent_requests = store.load_dependent_queued_requests(&self.room_id).await?;

        // Changed for Dirac: what the user took back is not shown again while
        // its redaction waits, nor is a reaction to it.
        let taken_back: HashSet<OwnedTransactionId> = dependent_requests
            .iter()
            .filter(|dependent| {
                matches!(dependent.kind, DependentQueuedRequestKind::RedactEventWithReason { .. })
            })
            .map(|dependent| dependent.parent_transaction_id.clone())
            .collect();
        queued_requests.retain(|queued| {
            !taken_back.contains(&queued.transaction_id)
                && !self.taken_back.has(&self.room_id, &queued.transaction_id)
        });
        dependent_requests.retain(|dependent| {
            !taken_back.contains(&*dependent.own_transaction_id)
                && !taken_back.contains(&dependent.parent_transaction_id)
        });

        // Changed for Dirac: an event with an edit waiting for it to be sent
        // shows the edit, the newest one, as it did before the client stopped.
        let mut waiting_edits: HashMap<OwnedTransactionId, (MilliSecondsSinceUnixEpoch, _)> =
            HashMap::new();
        for dependent in &dependent_requests {
            if dependent.parent_key.is_some() {
                continue;
            }
            let DependentQueuedRequestKind::EditEvent { new_content, extra_content } =
                &dependent.kind
            else {
                continue;
            };
            let newer = waiting_edits
                .get(&dependent.parent_transaction_id)
                .is_none_or(|(created_at, _)| *created_at <= dependent.created_at);
            if newer {
                waiting_edits.insert(
                    dependent.parent_transaction_id.clone(),
                    (dependent.created_at, (new_content.clone(), extra_content.clone())),
                );
            }
        }

        let local_requests = queued_requests.into_iter().filter_map(|queued| {
            Some(LocalEcho {
                transaction_id: queued.transaction_id.clone(),
                content: match queued.kind {
                    QueuedRequestKind::Event { content, extra_content, .. } => {
                        // Changed for Dirac: an edit brings the extra content
                        // of the event it edits.
                        let (content, extra_content) = waiting_edits
                            .remove(&queued.transaction_id)
                            .map_or((content, extra_content), |(_, edited)| edited);
                        LocalEchoContent::Event {
                            serialized_event: upload::merge_extra_content(content, extra_content)
                                .ok()?,
                            send_handle: SendHandle {
                                room: room.clone(),
                                transaction_id: queued.transaction_id,
                                media_handles: vec![],
                                created_at: queued.created_at,
                            },
                            send_error: queued.error,
                        }
                    }

                    QueuedRequestKind::MediaUpload { .. } => {
                        // Don't return uploaded medias as their own things; the
                        // accompanying event represented as a dependent request
                        // should be sufficient.
                        return None;
                    }

                    QueuedRequestKind::Redaction { redacts, reason } => {
                        LocalEchoContent::Redaction {
                            redacts,
                            reason,
                            send_handle: SendHandle {
                                room: room.clone(),
                                transaction_id: queued.transaction_id,
                                media_handles: vec![],
                                created_at: queued.created_at,
                            },
                            send_error: queued.error,
                        }
                    }
                },
            })
        });

        let reactions_and_medias =
            dependent_requests.into_iter().filter_map(|dep| match dep.kind {
                DependentQueuedRequestKind::EditEvent { .. }
                | DependentQueuedRequestKind::RedactEventWithReason { .. } => {
                    // TODO: reflect local redacts too? (Changed for Dirac: an
                    // edit is shown in its event's echo, above.)
                    None
                }

                DependentQueuedRequestKind::ReactEvent { key } => Some(LocalEcho {
                    transaction_id: dep.own_transaction_id.clone().into(),
                    content: LocalEchoContent::React {
                        key,
                        send_handle: SendHandle {
                            room: room.clone(),
                            transaction_id: dep.own_transaction_id.into(),
                            media_handles: vec![],
                            created_at: dep.created_at,
                        },
                        applies_to: dep.parent_transaction_id,
                    },
                }),

                DependentQueuedRequestKind::UploadFileOrThumbnail { .. } => {
                    // Don't reflect these: only the associated event is
                    // interesting to observers.
                    None
                }

                DependentQueuedRequestKind::FinishUpload {
                    local_echo,
                    file_upload,
                    thumbnail_info,
                    extra_content,
                } => {
                    let upload_thumbnail_txn = thumbnail_info.map(|info| info.txn);

                    // If one of the uploads wedged, the media event is wedged
                    // too.
                    let send_error = media_upload_errors.remove(&file_upload).or_else(|| {
                        upload_thumbnail_txn
                            .as_ref()
                            .and_then(|txn| media_upload_errors.remove(&**txn))
                    });

                    // Materialize as an event local echo.
                    Some(LocalEcho {
                        transaction_id: dep.own_transaction_id.clone().into(),
                        content: LocalEchoContent::Event {
                            serialized_event: upload::merge_extra_content(
                                SerializableEventContent::new(&(*local_echo).into()).ok()?,
                                extra_content,
                            )
                            .ok()?,
                            send_handle: SendHandle {
                                room: room.clone(),
                                transaction_id: dep.own_transaction_id.into(),
                                media_handles: vec![MediaHandles {
                                    upload_thumbnail_txn,
                                    upload_file_txn: file_upload,
                                }],
                                created_at: dep.created_at,
                            },
                            send_error,
                        },
                    })
                }

                #[cfg(feature = "unstable-msc4274")]
                DependentQueuedRequestKind::FinishGallery {
                    local_echo,
                    item_infos,
                    extra_content,
                } => {
                    // Materialize as an event local echo.
                    self.create_gallery_local_echo(
                        dep.own_transaction_id,
                        room,
                        dep.created_at,
                        local_echo,
                        item_infos,
                        extra_content,
                        &mut media_upload_errors,
                    )
                }
            });

        Ok(local_requests.chain(reactions_and_medias).collect())
    }

    /// Create a local echo for a gallery event.
    #[cfg(feature = "unstable-msc4274")]
    #[allow(clippy::too_many_arguments)]
    fn create_gallery_local_echo(
        &self,
        transaction_id: ChildTransactionId,
        room: &RoomSendQueue,
        created_at: MilliSecondsSinceUnixEpoch,
        local_echo: Box<RoomMessageEventContent>,
        item_infos: Vec<FinishGalleryItemInfo>,
        extra_content: Option<serde_json::Map<String, serde_json::Value>>,
        media_upload_errors: &mut HashMap<OwnedTransactionId, QueueWedgeError>,
    ) -> Option<LocalEcho> {
        // If any of the uploads wedged, the gallery event is wedged too.
        let send_error = item_infos.iter().find_map(|i| {
            media_upload_errors.remove(&i.file_upload).or_else(|| {
                i.thumbnail_info.as_ref().and_then(|info| media_upload_errors.remove(&*info.txn))
            })
        });

        Some(LocalEcho {
            transaction_id: transaction_id.clone().into(),
            content: LocalEchoContent::Event {
                serialized_event: upload::merge_extra_content(
                    SerializableEventContent::new(&(*local_echo).into()).ok()?,
                    upload::gallery_extra_content(
                        extra_content,
                        item_infos.iter().map(|item| item.extra_content.clone()),
                    ),
                )
                .ok()?,
                send_handle: SendHandle {
                    room: room.clone(),
                    transaction_id: transaction_id.into(),
                    media_handles: item_infos
                        .into_iter()
                        .map(|i| MediaHandles {
                            upload_thumbnail_txn: i.thumbnail_info.map(|info| info.txn),
                            upload_file_txn: i.file_upload,
                        })
                        .collect(),
                    created_at,
                },
                send_error,
            },
        })
    }

    /// Try to apply a single dependent request, whether it's local or remote.
    ///
    /// This swallows errors that would retrigger every time if we retried
    /// applying the dependent request: invalid edit content, etc.
    ///
    /// Returns true if the dependent request has been sent (or should not be
    /// retried later).
    #[instrument(skip_all)]
    async fn try_apply_single_dependent_request(
        &self,
        client: &Client,
        dependent_request: DependentQueuedRequest,
        new_updates: &mut Vec<RoomSendQueueUpdate>,
        promoted_edits: &mut Vec<PromotedEdit>,
    ) -> Result<bool, RoomSendQueueError> {
        let store = client.state_store();

        let parent_key = dependent_request.parent_key;

        match dependent_request.kind {
            DependentQueuedRequestKind::EditEvent { new_content, extra_content } => {
                if let Some(parent_key) = parent_key {
                    let Some(event_id) = parent_key.into_event_id() else {
                        return Err(RoomSendQueueError::StorageError(
                            RoomSendQueueStorageError::InvalidParentKey,
                        ));
                    };

                    // The parent event has been sent, so send an edit event.
                    let room = client
                        .get_room(&self.room_id)
                        .ok_or(RoomSendQueueError::RoomDisappeared)?;

                    // Check the event is one we know how to edit with an edit
                    // event.

                    // Changed for Dirac: fields the typed content doesn't know
                    // about, to put back in the edit
                    // (`upload::unknown_fields`).
                    let mut unknown_fields = None;

                    // It must be deserializable…
                    let edited_content = match new_content.deserialize() {
                        Ok(AnyMessageLikeEventContent::RoomMessage(c)) => {
                            unknown_fields = upload::unknown_fields(&new_content, &c);

                            // Assume no relationships.
                            EditedContent::RoomMessage(c.into())
                        }

                        Ok(AnyMessageLikeEventContent::UnstablePollStart(c)) => {
                            let poll_start = c.poll_start().clone();
                            EditedContent::PollStart {
                                fallback_text: poll_start.question.text.clone(),
                                new_content: poll_start,
                            }
                        }

                        Ok(c) => {
                            warn!("Unsupported edit content type: {:?}", c.event_type());
                            return Ok(true);
                        }

                        Err(err) => {
                            warn!("Unable to deserialize: {err}");
                            return Ok(true);
                        }
                    };

                    let edit_event = match room.make_edit_event(&event_id, edited_content).await {
                        Ok(e) => e,
                        // Changed for Dirac: the event cannot be asked for
                        // now; the edit is tried again with the next look.
                        Err(crate::room::edit::EditError::Fetch(err))
                            if as_variant::as_variant!(&*err, crate::Error::Http)
                                .is_some_and(|err| err.may_pass()) =>
                        {
                            warn!("couldn't get the event to edit, keeping the edit: {err}");
                            self.edit_left.store(true, Ordering::SeqCst);
                            return Ok(false);
                        }
                        Err(err) => {
                            warn!("couldn't create edited event: {err}");
                            return Ok(true);
                        }
                    };

                    let mut edit_json = serde_json::to_value(&edit_event)
                        .map_err(RoomSendQueueStorageError::JsonSerialization)?;

                    // The extra content only goes in the new content: the top
                    // level is what push rules see, and an edit mustn't notify
                    // again.
                    if let Some(serde_json::Value::Object(edited)) =
                        edit_json.get_mut("m.new_content")
                    {
                        for mut fields in unknown_fields.into_iter().chain(extra_content) {
                            // The edit has its own relation and new content.
                            fields.remove("m.relates_to");
                            fields.remove("m.new_content");
                            upload::merge_missing_fields(edited, fields);
                        }
                    }

                    // Queue the edit event in the send queue 🧠.
                    let serializable = SerializableEventContent::from_raw(
                        Raw::from_json(
                            serde_json::value::to_raw_value(&edit_json)
                                .map_err(RoomSendQueueStorageError::JsonSerialization)?,
                        ),
                        edit_event.event_type().to_string(),
                    );

                    let edit_transaction_id: OwnedTransactionId =
                        dependent_request.own_transaction_id.into();
                    store
                        .save_send_queue_request(
                            &self.room_id,
                            edit_transaction_id.clone(),
                            dependent_request.created_at,
                            serializable.clone().into(),
                            Self::HIGH_PRIORITY,
                        )
                        .await
                        .map_err(RoomSendQueueStorageError::StateStoreError)?;
                    promoted_edits.push((
                        edit_transaction_id,
                        serializable,
                        dependent_request.created_at,
                    ));
                } else {
                    // The parent event is still local; update the local echo.
                    let parent_transaction_id = &dependent_request.parent_transaction_id;

                    // Changed for Dirac: the event takes it in, as the user no
                    // longer wants what it said, unless it was given up on:
                    // with new content it would go by itself. That is all when
                    // it was refused and no earlier attempt of this run may
                    // have arrived, or when it never left. Any
                    // other may have reached the homeserver, which answers a new
                    // attempt with the same transaction ID with the event as
                    // first sent: the edit would be lost. It also waits for the
                    // event to be sent, and is then sent as an edit of it.
                    let never_left = self.unsent.lock().contains(parent_transaction_id);
                    let tried = self.tried.lock().contains_key(parent_transaction_id);
                    let parent = store
                        .load_send_queue_requests(&self.room_id)
                        .await
                        .map_err(RoomSendQueueStorageError::StateStoreError)?
                        .into_iter()
                        .find(|request| request.transaction_id == *parent_transaction_id);
                    let Some(parent) = parent else { return Ok(false) };
                    let (takes_it, follows) = match &parent.error {
                        Some(error) if was_given_up(error) => (false, false),
                        Some(error) if was_refused(error) => (true, tried),
                        _ => (true, !never_left),
                    };
                    let says = |content: &SerializableEventContent| {
                        content.raw().0.json().get().to_owned()
                    };
                    let has_it = || {
                        parent.as_event().is_some_and(|content| says(content) == says(&new_content))
                    };
                    if !takes_it || (follows && has_it()) {
                        return Ok(false);
                    }

                    let request = QueuedRequestKind::Event {
                        content: new_content,
                        extra_content,
                        #[cfg(feature = "unstable-msc4354")]
                        sticky_duration: self
                            .sticky_duration_of(store, parent_transaction_id)
                            .await?,
                        local_media: self.local_media_of(store, parent_transaction_id).await?,
                    };

                    let edited = store
                        .update_send_queue_request(&self.room_id, parent_transaction_id, request)
                        .await
                        .map_err(RoomSendQueueStorageError::StateStoreError)?;

                    if !edited {
                        warn!("missing local echo upon dependent edit");
                    }
                    if follows {
                        return Ok(false);
                    }
                }
            }

            DependentQueuedRequestKind::RedactEventWithReason { reason } => {
                if let Some(parent_key) = parent_key {
                    let Some(event_id) = parent_key.into_event_id() else {
                        return Err(RoomSendQueueError::StorageError(
                            RoomSendQueueStorageError::InvalidParentKey,
                        ));
                    };

                    // Added for Dirac: unless a sync brought it first.
                    let parent = &dependent_request.parent_transaction_id;
                    let to_redact = self.taken_back.answered(&self.room_id, parent);
                    self.taken_back.save(store).await;
                    if !to_redact {
                        return Ok(true);
                    }

                    // The parent event has been sent; send a redaction.
                    let room = client
                        .get_room(&self.room_id)
                        .ok_or(RoomSendQueueError::RoomDisappeared)?;

                    // Ideally we'd use the send queue to send the redaction,
                    // but the protocol has changed the shape of a
                    // room.redaction after v11, so keep it simple and try once
                    // here.

                    if let Err(err) = room
                        .redact(
                            &event_id,
                            reason.as_deref(),
                            Some(dependent_request.own_transaction_id.into()),
                        )
                        .await
                    {
                        warn!("error when sending a redact for {event_id}: {err}");
                        return Ok(false);
                    }
                } else {
                    // The parent event is still local (sending must have
                    // failed); redact the local echo.
                    let parent = &dependent_request.parent_transaction_id;
                    match self.remove_deleted(store, parent, reason).await? {
                        Deletion::Removed => {}
                        Deletion::NotFound => warn!("missing local echo upon dependent redact"),
                        // Added for Dirac: the sync that just brought it wakes
                        // the queue for it.
                        Deletion::Arrived => return Ok(false),
                    }
                }
            }

            DependentQueuedRequestKind::ReactEvent { key } => {
                if let Some(parent_key) = parent_key {
                    let Some(parent_event_id) = parent_key.into_event_id() else {
                        return Err(RoomSendQueueError::StorageError(
                            RoomSendQueueStorageError::InvalidParentKey,
                        ));
                    };

                    // Queue the reaction event in the send queue 🧠.
                    let react_event =
                        ReactionEventContent::new(Annotation::new(parent_event_id, key)).into();
                    let serializable = SerializableEventContent::from_raw(
                        Raw::new(&react_event)
                            .map_err(RoomSendQueueStorageError::JsonSerialization)?,
                        react_event.event_type().to_string(),
                    );

                    store
                        .save_send_queue_request(
                            &self.room_id,
                            dependent_request.own_transaction_id.into(),
                            dependent_request.created_at,
                            serializable.into(),
                            Self::HIGH_PRIORITY,
                        )
                        .await
                        .map_err(RoomSendQueueStorageError::StateStoreError)?;
                } else {
                    // Not applied yet, we should retry later => false.
                    return Ok(false);
                }
            }

            DependentQueuedRequestKind::UploadFileOrThumbnail {
                content_type,
                cache_key,
                related_to,
                parent_is_thumbnail_upload,
            } => {
                let Some(parent_key) = parent_key else {
                    // Not finished yet, we should retry later => false.
                    return Ok(false);
                };
                self.handle_dependent_file_or_thumbnail_upload(
                    client,
                    dependent_request.own_transaction_id.into(),
                    parent_key,
                    content_type,
                    cache_key,
                    related_to,
                    parent_is_thumbnail_upload,
                )
                .await?;
            }

            DependentQueuedRequestKind::FinishUpload {
                local_echo,
                file_upload,
                thumbnail_info,
                extra_content,
            } => {
                let Some(parent_key) = parent_key else {
                    // Not finished yet, we should retry later => false.
                    return Ok(false);
                };
                self.handle_dependent_finish_upload(
                    client,
                    dependent_request.own_transaction_id.into(),
                    dependent_request.created_at,
                    parent_key,
                    *local_echo,
                    file_upload,
                    thumbnail_info,
                    extra_content,
                    new_updates,
                )
                .await?;
            }

            #[cfg(feature = "unstable-msc4274")]
            DependentQueuedRequestKind::FinishGallery { local_echo, item_infos, extra_content } => {
                let Some(parent_key) = parent_key else {
                    // Not finished yet, we should retry later => false.
                    return Ok(false);
                };
                self.handle_dependent_finish_gallery_upload(
                    client,
                    dependent_request.own_transaction_id.into(),
                    dependent_request.created_at,
                    parent_key,
                    *local_echo,
                    item_infos,
                    extra_content,
                    new_updates,
                )
                .await?;
            }
        }

        Ok(true)
    }

    #[instrument(skip(self))]
    async fn apply_dependent_requests(
        &self,
        new_updates: &mut Vec<RoomSendQueueUpdate>,
        promoted_edits: &mut Vec<PromotedEdit>,
    ) -> Result<(), RoomSendQueueError> {
        let guard = self.store.lock().await;
        let client = guard.client()?;
        let being_sent = guard.being_sent.as_ref().map(|info| info.transaction_id.as_ref());
        self.edit_left.store(false, Ordering::SeqCst);
        Ok(self.apply_dependents(&client, being_sent, None, new_updates, promoted_edits).await?)
    }

    /// Changed for Dirac: applies the dependent requests that can be; with
    /// `only`, those of these whose parent was sent. To be called with the
    /// store lock held.
    async fn apply_dependents(
        &self,
        client: &Client,
        being_sent: Option<&TransactionId>,
        only: Option<&[&TransactionId]>,
        new_updates: &mut Vec<RoomSendQueueUpdate>,
        promoted_edits: &mut Vec<PromotedEdit>,
    ) -> Result<(), RoomSendQueueStorageError> {
        let store = client.state_store();

        let mut dependent_requests = store.load_dependent_queued_requests(&self.room_id).await?;
        if let Some(only) = only {
            dependent_requests.retain(|dependent| {
                dependent.parent_key.is_some() && only.contains(&&*dependent.own_transaction_id)
            });
        }

        let num_initial_dependent_requests = dependent_requests.len();
        if num_initial_dependent_requests == 0 {
            // Returning early here avoids a bit of useless logging.
            return Ok(());
        }

        let canonicalized_dependent_requests = canonicalize_dependent_requests(&dependent_requests);

        // Get rid of the all non-canonical dependent events.
        for original in &dependent_requests {
            if !canonicalized_dependent_requests
                .iter()
                .any(|canonical| canonical.own_transaction_id == original.own_transaction_id)
            {
                store
                    .remove_dependent_queued_request(&self.room_id, &original.own_transaction_id)
                    .await?;
            }
        }

        let mut num_dependent_requests = canonicalized_dependent_requests.len();

        debug!(
            num_dependent_requests,
            num_initial_dependent_requests, "starting handling of dependent requests"
        );

        // A request is marked as sent by readying its dependent requests and
        // then removing it. If the client stopped in between, a ready
        // dependent request proves that its parent was sent: the parent's row
        // is removed now, or it would be sent again (and an upload would no
        // longer find its file, which the dependent request moved).
        let mut queued_requests = store.load_send_queue_requests(&self.room_id).await?;
        for dependent in &canonicalized_dependent_requests {
            let parent = &dependent.parent_transaction_id;
            if dependent.parent_key.is_none()
                || being_sent == Some(&**parent)
                || !queued_requests.iter().any(|request| request.transaction_id == *parent)
            {
                continue;
            }
            warn!(txn_id = %parent, "removing a request that was sent before the client stopped");
            store.remove_send_queue_request(&self.room_id, parent).await?;
            self.thumbnail_file_sizes.lock().remove(parent);
            queued_requests.retain(|request| request.transaction_id != *parent);
        }

        // A dependent request is promoted by saving a request under its own
        // transaction id, and then removing it. If the client stopped in
        // between, the request is there already: applying the dependent
        // request again would queue a second upload or event.

        for dependent in canonicalized_dependent_requests {
            let dependent_id = dependent.own_transaction_id.clone();

            if queued_requests.iter().any(|request| *request.transaction_id == *dependent_id) {
                debug!(txn_id = ?dependent_id, "dependent request already promoted, removing it");
                store.remove_dependent_queued_request(&self.room_id, &dependent_id).await?;
                num_dependent_requests -= 1;
                continue;
            }

            match self
                .try_apply_single_dependent_request(client, dependent, new_updates, promoted_edits)
                .await
            {
                Ok(should_remove) => {
                    if should_remove {
                        // The dependent request has been successfully applied,
                        // forget about it.
                        store.remove_dependent_queued_request(&self.room_id, &dependent_id).await?;

                        num_dependent_requests -= 1;
                    }
                }

                Err(err) => {
                    warn!("error when applying single dependent request: {err}");
                }
            }
        }

        debug!(
            leftover_dependent_requests = num_dependent_requests,
            "stopped handling dependent request"
        );

        Ok(())
    }

    /// Remove a single dependent request from storage.
    async fn remove_dependent_send_queue_request(
        &self,
        dependent_event_id: &ChildTransactionId,
    ) -> Result<bool, RoomSendQueueStorageError> {
        Ok(self
            .store
            .lock()
            .await
            .client()?
            .state_store()
            .remove_dependent_queued_request(&self.room_id, dependent_event_id)
            .await?)
    }
}

#[cfg(feature = "unstable-msc4274")]
/// Metadata needed for pushing gallery item uploads onto the send queue.
struct GalleryItemQueueInfo {
    content_type: Mime,
    upload_file_txn: OwnedTransactionId,
    file_media_request: MediaRequestParameters,
    thumbnail: Option<QueueThumbnailInfo>,
    extra_content: Option<serde_json::Map<String, serde_json::Value>>,
}

/// The content of a local echo.
#[derive(Clone, Debug)]
pub enum LocalEchoContent {
    /// The local echo contains an actual event ready to display.
    Event {
        /// Content of the event itself (along with its type) that we are about
        /// to send.
        serialized_event: SerializableEventContent,
        /// A handle to manipulate the sending of the associated event.
        send_handle: SendHandle,
        /// Whether trying to send this local echo failed in the past with an
        /// unrecoverable error (see [`SendQueueRoomError::is_recoverable`]).
        send_error: Option<QueueWedgeError>,
    },

    /// A local echo has been reacted to.
    React {
        /// The key with which the local echo has been reacted to.
        key: String,
        /// A handle to manipulate the sending of the reaction.
        send_handle: SendHandle,
        /// The local echo which has been reacted to.
        applies_to: OwnedTransactionId,
    },

    /// A local echo of a redaction event.
    Redaction {
        /// The ID of the redacted event.
        redacts: OwnedEventId,
        /// The reason for the event being redacted.
        reason: Option<String>,
        /// A handle to manipulate the sending of the associated event.
        send_handle: SendHandle,
        /// Whether trying to send this local echo failed in the past with an
        /// unrecoverable error (see [`SendQueueRoomError::is_recoverable`]).
        send_error: Option<QueueWedgeError>,
    },
}

/// A local representation for a request that hasn't been sent yet to the user's
/// homeserver.
#[derive(Clone, Debug)]
pub struct LocalEcho {
    /// Transaction id used to identify the associated request.
    pub transaction_id: OwnedTransactionId,
    /// The content for the local echo.
    pub content: LocalEchoContent,
}

/// An update to a room send queue, observable with
/// [`RoomSendQueue::subscribe`].
#[derive(Clone, Debug)]
pub enum RoomSendQueueUpdate {
    /// A new local event is being sent.
    ///
    /// There's been a user query to create this event. It is being sent to the
    /// server.
    NewLocalEvent(LocalEcho),

    /// A local event that hadn't been sent to the server yet has been cancelled
    /// before sending.
    CancelledLocalEvent {
        /// Transaction id used to identify this event.
        transaction_id: OwnedTransactionId,
    },

    /// A local event's content has been replaced with something else.
    ReplacedLocalEvent {
        /// Transaction id used to identify this event.
        transaction_id: OwnedTransactionId,

        /// The new content replacing the previous one.
        new_content: SerializableEventContent,
    },

    /// An error happened when an event was being sent.
    ///
    /// The event has not been removed from the queue. A recoverable error
    /// disables the room's send queue, which must then be manually re-enabled;
    /// an unrecoverable one wedges the request, which blocks its room's queue
    /// until the request is unwedged or aborted.
    SendError {
        /// Transaction id used to identify this event.
        transaction_id: OwnedTransactionId,
        /// Error received while sending the event.
        error: Arc<crate::Error>,
        /// Whether the error is considered recoverable or not.
        ///
        /// An error that's recoverable will disable the room's send queue,
        /// while an unrecoverable error will be parked, until it's retried or
        /// aborted.
        is_recoverable: bool,
    },

    /// The event has been unwedged and sending is now being retried.
    RetryEvent {
        /// Transaction id used to identify this event.
        transaction_id: OwnedTransactionId,
    },

    /// The event has been sent to the server, and the query returned
    /// successfully.
    SentEvent {
        /// Transaction id used to identify this event.
        transaction_id: OwnedTransactionId,
        /// Received event id from the send response.
        event_id: OwnedEventId,
    },

    /// A media upload (consisting of a file and possibly a thumbnail) has made
    /// progress.
    MediaUpload {
        /// The media event this uploaded media relates to.
        related_to: OwnedTransactionId,

        /// The final media source for the file if it has finished uploading.
        file: Option<MediaSource>,

        /// The index of the media within the transaction. A file and its
        /// thumbnail share the same index. Will always be 0 for non-gallery
        /// media uploads.
        index: u64,

        /// The combined upload progress across the file and, if existing, its
        /// thumbnail. For gallery uploads, the progress is reported per indexed
        /// gallery item.
        progress: AbstractProgress,
    },
}

/// A [`RoomSendQueueUpdate`] with an associated [`OwnedRoomId`].
///
/// This is used by [`SendQueue::subscribe`] to get a single channel to receive
/// updates for all [`RoomSendQueue`]s.
#[derive(Clone, Debug)]
pub struct SendQueueUpdate {
    /// The room where the update happened.
    pub room_id: OwnedRoomId,

    /// The update for this room.
    pub update: RoomSendQueueUpdate,
}

/// An error triggered by the send queue module.
#[derive(Debug, thiserror::Error)]
pub enum RoomSendQueueError {
    /// The room isn't in the joined state.
    #[error("the room isn't in the joined state")]
    RoomNotJoined,

    /// The room is missing from the client.
    ///
    /// This happens only whenever the client is shutting down.
    #[error("the room is now missing from the client")]
    RoomDisappeared,

    /// Error coming from storage.
    #[error(transparent)]
    StorageError(#[from] RoomSendQueueStorageError),

    /// The attachment event failed to be created.
    #[error("the attachment event could not be created")]
    FailedToCreateAttachment,

    /// The target of an [`RoomSendQueue::edit_with_attachment`] can't be
    /// edited with a new attachment.
    #[error(transparent)]
    Edit(#[from] crate::room::edit::EditError),

    /// The gallery contains no items.
    #[cfg(feature = "unstable-msc4274")]
    #[error("the gallery contains no items")]
    EmptyGallery,

    /// The gallery event failed to be created.
    #[cfg(feature = "unstable-msc4274")]
    #[error("the gallery event could not be created")]
    FailedToCreateGallery,
}

/// An error triggered by the send queue storage.
#[derive(Debug, thiserror::Error)]
pub enum RoomSendQueueStorageError {
    /// Error caused by the state store.
    #[error(transparent)]
    StateStoreError(#[from] StoreError),

    /// Error caused by the event cache store.
    #[error(transparent)]
    EventCacheStoreError(#[from] EventCacheStoreError),

    /// Error caused by the event cache store.
    #[error(transparent)]
    MediaStoreError(#[from] MediaStoreError),

    /// Error caused when attempting to get a handle on the event cache store.
    #[error(transparent)]
    LockError(#[from] CrossProcessLockError),

    /// Error caused when (de)serializing into/from json.
    #[error(transparent)]
    JsonSerialization(#[from] serde_json::Error),

    /// A parent key was expected to be of a certain type, and it was another
    /// type instead.
    #[error("a dependent event had an invalid parent key type")]
    InvalidParentKey,

    /// The client is shutting down.
    #[error("The client is shutting down.")]
    ClientShuttingDown,

    /// An operation not implemented on a send handle.
    #[error("This operation is not implemented for media uploads")]
    OperationNotImplementedYet,

    /// Trying to edit a media caption for something that's not a media.
    #[error("Can't edit a media caption when the underlying event isn't a media")]
    InvalidMediaCaptionEdit,
}

/// Extra transaction IDs useful during an upload.
#[derive(Clone, Debug)]
struct MediaHandles {
    /// Transaction id used when uploading the thumbnail.
    ///
    /// Optional because a media can be uploaded without a thumbnail.
    upload_thumbnail_txn: Option<OwnedTransactionId>,

    /// Transaction id used when uploading the media itself.
    upload_file_txn: OwnedTransactionId,
}

/// Future returned by [`RoomSendQueue::send`].
#[allow(missing_debug_implementations)]
pub struct SendEvent<'a> {
    queue: &'a RoomSendQueue,
    content: AnyMessageLikeEventContent,
    extra_content: Option<serde_json::Map<String, serde_json::Value>>,
    #[cfg(feature = "unstable-msc4354")]
    sticky_duration: Option<StickyDurationMs>,
}

impl<'a> SendEvent<'a> {
    /// Merge additional top-level fields into the outgoing event's content.
    ///
    /// The event's own fields take precedence on conflicts. The additional
    /// fields stay with the event if it is edited before it is sent.
    pub fn with_extra_content(
        mut self,
        extra_content: serde_json::Map<String, serde_json::Value>,
    ) -> Self {
        self.extra_content = Some(extra_content);
        self
    }

    /// Send the event as a sticky event for `duration`, clamped to one hour.
    ///
    /// Note that if the homeserver doesn't support sticky events, it will
    /// ignore the duration and send the event unsticky. Server support can
    /// be checked with [`Client::supports_sticky_events`].
    #[cfg(feature = "unstable-msc4354")]
    pub fn with_sticky_duration(mut self, duration: Duration) -> Self {
        self.sticky_duration = Some(sticky_duration_ms(duration));
        self
    }
}

impl<'a> IntoFuture for SendEvent<'a> {
    type Output = Result<SendHandle, RoomSendQueueError>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            let serialized = SerializableEventContent::new(&self.content)
                .map_err(RoomSendQueueStorageError::JsonSerialization)?;
            self.queue
                .send_serialized(
                    serialized,
                    self.extra_content,
                    #[cfg(feature = "unstable-msc4354")]
                    self.sticky_duration,
                    None,
                    // Built here from content: nothing in it was uploaded by
                    // this queue (forwarded media is not concerned).
                    LocalMediaStatus::NotUploaded,
                )
                .await
        })
    }
}

/// Future returned by [`RoomSendQueue::send_raw`].
#[allow(missing_debug_implementations)]
pub struct SendRawEvent<'a> {
    queue: &'a RoomSendQueue,
    content: SerializableEventContent,
    #[cfg(feature = "unstable-msc4354")]
    sticky_duration: Option<StickyDurationMs>,
    transaction_id: Option<OwnedTransactionId>,
    local_media: LocalMediaStatus,
}

impl SendRawEvent<'_> {
    /// Changed for Dirac: says what the media the event refers to went up
    /// as, when the caller uploaded it (see [`LocalMediaStatus`]); by
    /// default the event refers to no media the caller uploaded.
    pub fn with_local_media(mut self, local_media: LocalMediaStatus) -> Self {
        self.local_media = local_media;
        self
    }

    /// Queue the event under the given transaction id instead of a new one.
    ///
    /// The caller can then tell, after a restart, whether it queued the event
    /// already: the id must not be in use in the room's queue.
    pub fn with_transaction_id(mut self, transaction_id: OwnedTransactionId) -> Self {
        self.transaction_id = Some(transaction_id);
        self
    }

    /// Send the event as a sticky event for `duration`, clamped to one hour.
    ///
    /// Note that if the homeserver doesn't support sticky events, it will
    /// ignore the duration and send the event unsticky. Server support can
    /// be checked with [`Client::supports_sticky_events`].
    #[cfg(feature = "unstable-msc4354")]
    pub fn with_sticky_duration(mut self, duration: Duration) -> Self {
        self.sticky_duration = Some(sticky_duration_ms(duration));
        self
    }
}

impl<'a> IntoFuture for SendRawEvent<'a> {
    type Output = Result<SendHandle, RoomSendQueueError>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            self.queue
                .send_serialized(
                    self.content,
                    None,
                    #[cfg(feature = "unstable-msc4354")]
                    self.sticky_duration,
                    self.transaction_id,
                    self.local_media,
                )
                .await
        })
    }
}

/// A handle to manipulate an event that was scheduled to be sent to a room.
///
/// The event may be a room message, a media upload, a redaction or a reaction;
/// [`Self::edit`] and [`Self::react`] only apply to the first two, and return
/// `false`/`None` for the others.
#[derive(Clone, Debug)]
pub struct SendHandle {
    /// Link to the send queue used to send this request.
    room: RoomSendQueue,

    /// Transaction id used for the sent request.
    ///
    /// If this is a media upload, this is the "main" transaction id, i.e. the
    /// one used to send the event, and that will be seen by observers.
    transaction_id: OwnedTransactionId,

    /// Additional handles for a media upload.
    media_handles: Vec<MediaHandles>,

    /// The time at which the event to be sent has been created.
    pub created_at: MilliSecondsSinceUnixEpoch,
}

impl SendHandle {
    /// Creates a new [`SendHandle`].
    #[cfg(test)]
    pub(crate) fn new(
        room: RoomSendQueue,
        transaction_id: OwnedTransactionId,
        created_at: MilliSecondsSinceUnixEpoch,
    ) -> Self {
        Self { room, transaction_id, media_handles: vec![], created_at }
    }

    /// Returns the [`TransactionId`] used for sending the associated event.
    pub fn transaction_id(&self) -> &TransactionId {
        &self.transaction_id
    }

    fn nyi_for_uploads(&self) -> Result<(), RoomSendQueueStorageError> {
        if !self.media_handles.is_empty() {
            Err(RoomSendQueueStorageError::OperationNotImplementedYet)
        } else {
            Ok(())
        }
    }

    /// Added for Dirac: tells the queue that the homeserver has the event, for
    /// whoever sees it among the room's events. The queue knows it by itself
    /// only of what a sync brings while it runs: not of an event that came
    /// before the client started again, with its answer lost. If the
    /// homeserver refuses it from now on it counts as sent all the same, and
    /// what waits for it follows.
    ///
    /// Does nothing for what is no longer queued.
    pub async fn note_arrived(&self, event_id: &EventId) -> Result<(), RoomSendQueueStorageError> {
        let queue = &self.room.inner.queue;
        {
            // What was sent leaves the store under this lock.
            let guard = queue.store.lock().await;
            let client = guard.client()?;
            let requests = client.state_store().load_send_queue_requests(&queue.room_id).await?;
            let queued = requests.iter().any(|request| {
                request.transaction_id == self.transaction_id && request.as_event().is_some()
            });
            if !queued {
                return Ok(());
            }
            queue.tried.lock().insert(self.transaction_id.clone(), Some(event_id.to_owned()));
        }
        self.room.inner.notifier.notify_one();
        Ok(())
    }

    /// Aborts the sending of the event, if it wasn't sent yet.
    ///
    /// Returns true if the sending could be aborted, false if not (i.e. the
    /// event had already been sent).
    pub async fn abort(&self) -> Result<bool, RoomSendQueueStorageError> {
        self.abort_with_reason(None).await
    }

    /// Aborts the sending of the event, if it wasn't sent yet and isn't being
    /// sent.
    ///
    /// Unlike [`Self::abort`], an event whose request is being sent is left
    /// alone instead of being redacted once it's sent: the caller learns that
    /// the event goes out, and the user can still redact it then.
    ///
    /// Returns true if the sending could be aborted, false if not.
    pub async fn abort_unless_being_sent(&self) -> Result<bool, RoomSendQueueStorageError> {
        self.abort_impl(None, false).await
    }

    /// Added for Dirac: takes the request out of the queue if it is still
    /// parked after a failure for good: not one that was sent, taken back or
    /// is tried again meanwhile, nor one that waits for a new sign-in or for
    /// the room's encryption. For whoever cleans up after a failure they
    /// heard of, which may be long over.
    ///
    /// Returns whether it was taken out.
    pub async fn abort_if_wedged(&self) -> Result<bool, RoomSendQueueStorageError> {
        self.abort_given_up(false).await
    }

    /// Added for Dirac: the same, also for a request that would be tried
    /// again, unless it is being sent: for whoever gives it up as too old.
    pub async fn abort_if_wedged_or_queued(&self) -> Result<bool, RoomSendQueueStorageError> {
        self.abort_given_up(true).await
    }

    /// Added for Dirac: keeps the request in the queue as one that failed for
    /// good because of its age ([`GIVEN_UP`]), also one that waits for
    /// something: it goes again only once it is retried ([`Self::unwedge`]) or
    /// edited. Not one being sent. For whoever looks through the queue before
    /// it starts; tells no observer.
    ///
    /// Returns whether it was kept so.
    pub async fn give_up(&self) -> Result<bool, RoomSendQueueStorageError> {
        // Of a file, only the request whose turn it is has a row.
        let mut transaction_ids = vec![&*self.transaction_id];
        for handles in &self.media_handles {
            transaction_ids.push(&handles.upload_file_txn);
            transaction_ids.extend(handles.upload_thumbnail_txn.as_deref());
        }
        self.room.inner.queue.give_up(&transaction_ids).await
    }

    async fn abort_given_up(&self, queued: bool) -> Result<bool, RoomSendQueueStorageError> {
        if !self.room.inner.queue.remove_given_up(&self.transaction_id, queued).await? {
            return Ok(false);
        }
        // What was queued after it can go now.
        self.room.inner.notifier.notify_one();
        self.room.send_update(RoomSendQueueUpdate::CancelledLocalEvent {
            transaction_id: self.transaction_id.clone(),
        });
        Ok(true)
    }

    /// Aborts the sending of the event, if it wasn't sent yet, with an optional
    /// reason.
    ///
    /// If the event was being sent when the abort was requested and the send
    /// succeeds, the event is redacted server-side; the given reason is applied
    /// to that redaction. It is unused in every other case (the local echo is
    /// simply dropped).
    ///
    /// Returns true if the sending could be aborted, false if not (i.e. the
    /// event had already been sent).
    #[instrument(skip(self), fields(room_id = %self.room.inner.room.room_id(), txn_id = %self.transaction_id))]
    pub async fn abort_with_reason(
        &self,
        reason: Option<String>,
    ) -> Result<bool, RoomSendQueueStorageError> {
        self.abort_impl(reason, true).await
    }

    async fn abort_impl(
        &self,
        reason: Option<String>,
        redact_if_being_sent: bool,
    ) -> Result<bool, RoomSendQueueStorageError> {
        trace!("received an abort request");

        let queue = &self.room.inner.queue;

        for handles in &self.media_handles {
            if queue.abort_upload(&self.transaction_id, handles).await? {
                // Wake up the queue, in case it was blocked on this request
                // being wedged.
                self.room.inner.notifier.notify_one();

                // Propagate a cancelled update.
                self.room.send_update(RoomSendQueueUpdate::CancelledLocalEvent {
                    transaction_id: self.transaction_id.clone(),
                });

                return Ok(true);
            }

            // If it failed, it means the sending of the event is not a
            // dependent request anymore. Fall back to the regular code path
            // below, that handles aborting sending of an event.
        }

        // A reaction is queued as a dependent request of the event it applies
        // to, so it has no entry in the main queue as long as that
        // event hasn't been sent.
        let aborted =
            queue.remove_dependent_send_queue_request(&self.transaction_id.clone().into()).await?
                || queue.cancel_event(&self.transaction_id, reason, redact_if_being_sent).await?;

        if aborted {
            trace!("successful abort");

            // Wake up the queue, in case it was blocked on this request being
            // wedged.
            self.room.inner.notifier.notify_one();

            // Propagate a cancelled update too.
            self.room.send_update(RoomSendQueueUpdate::CancelledLocalEvent {
                transaction_id: self.transaction_id.clone(),
            });

            Ok(true)
        } else {
            debug!("local echo didn't exist anymore, can't abort");
            Ok(false)
        }
    }

    /// Edits the content of a local echo with a raw event content.
    ///
    /// Changed for Dirac: the raw content is all of what the event is to say:
    /// it replaces the extra content the event was queued with too, where
    /// [`Self::edit`] keeps that. A field left out of it is gone.
    ///
    /// Returns true if the event to be sent was replaced, false if not (i.e.
    /// the event had already been sent).
    ///
    /// This method should not be used for editing sticky events. Sticky events
    /// are collected in an ephemeral map. Entries in that map need to be
    /// updated by sending a replacing sticky event with updated content,
    /// not by using an `m.replace` relation. Nevertheless, this method
    /// applies edits of an _unsent_ sticky event on the queued event
    /// directly because it is safe to do so. If, however, the event has
    /// already been sent, the edit will be sent as an unsticky event.
    #[instrument(skip(self, new_content), fields(room_id = %self.room.inner.room.room_id(), txn_id = %self.transaction_id))]
    pub async fn edit_raw(
        &self,
        new_content: Raw<AnyMessageLikeEventContent>,
        event_type: String,
    ) -> Result<bool, RoomSendQueueStorageError> {
        self.edit_raw_impl(new_content, event_type, true, false).await
    }

    /// Changed for Dirac: edits the content of a local echo with a raw event
    /// content, if that is all there is to do: the homeserver surely does not
    /// have the event, and it isn't being sent.
    ///
    /// Unlike [`Self::edit_raw`], any other event is left alone: the caller
    /// learns that an edit would follow it as an event of its own, and can
    /// take note of that before it calls [`Self::edit_raw`].
    ///
    /// Returns true if the event to be sent was replaced, false if not.
    #[instrument(skip(self, new_content), fields(room_id = %self.room.inner.room.room_id(), txn_id = %self.transaction_id))]
    pub async fn edit_raw_in_place(
        &self,
        new_content: Raw<AnyMessageLikeEventContent>,
        event_type: String,
    ) -> Result<bool, RoomSendQueueStorageError> {
        self.edit_raw_impl(new_content, event_type, false, false).await
    }

    async fn edit_raw_impl(
        &self,
        new_content: Raw<AnyMessageLikeEventContent>,
        event_type: String,
        may_follow: bool,
        keep_extra_content: bool,
    ) -> Result<bool, RoomSendQueueStorageError> {
        trace!("received an edit request");
        self.nyi_for_uploads()?;

        let serializable = SerializableEventContent::from_raw(new_content, event_type);

        if let Some(new_content) = self
            .room
            .inner
            .queue
            .replace_event(&self.transaction_id, serializable, may_follow, keep_extra_content)
            .await?
        {
            trace!("successful edit");

            // Wake up the queue, in case the room was asleep before the edit.
            self.room.inner.notifier.notify_one();

            // Propagate a replaced update too.
            self.room.send_update(RoomSendQueueUpdate::ReplacedLocalEvent {
                transaction_id: self.transaction_id.clone(),
                new_content,
            });

            Ok(true)
        } else {
            debug!("local echo doesn't exist anymore, can't edit");
            Ok(false)
        }
    }

    /// Edits the content of a local echo with an event content.
    ///
    /// Returns true if the event to be sent was replaced, false if not (i.e.
    /// the event had already been sent).
    ///
    /// This method should not be used for editing sticky events. Sticky events
    /// are collected in an ephemeral map. Entries in that map need to be
    /// updated by sending a replacing sticky event with updated content,
    /// not by using an `m.replace` relation. Nevertheless, this method
    /// applies edits of an _unsent_ sticky event on the queued event
    /// directly because it is safe to do so. If, however, the event has
    /// already been sent, the edit will be sent as an unsticky event.
    pub async fn edit(
        &self,
        new_content: AnyMessageLikeEventContent,
    ) -> Result<bool, RoomSendQueueStorageError> {
        self.edit_raw_impl(
            Raw::new(&new_content).map_err(RoomSendQueueStorageError::JsonSerialization)?,
            new_content.event_type().to_string(),
            true,
            true,
        )
        .await
    }

    /// Edits the content of a local echo with a media caption.
    ///
    /// Will fail if the event to be sent, represented by this send handle,
    /// wasn't a media.
    pub async fn edit_media_caption(
        &self,
        caption: Option<String>,
        formatted_caption: Option<FormattedBody>,
        mentions: Option<Mentions>,
    ) -> Result<bool, RoomSendQueueStorageError> {
        if let Some(new_content) = self
            .room
            .inner
            .queue
            .edit_media_caption(&self.transaction_id, caption, formatted_caption, mentions)
            .await?
        {
            trace!("successful edit of media caption");

            // Wake up the queue, in case the room was asleep before the edit.
            self.room.inner.notifier.notify_one();

            // Propagate a replaced update too.
            self.room.send_update(RoomSendQueueUpdate::ReplacedLocalEvent {
                transaction_id: self.transaction_id.clone(),
                new_content,
            });

            Ok(true)
        } else {
            debug!("local echo doesn't exist anymore, can't edit media caption");
            Ok(false)
        }
    }

    /// Unwedge the local echo associated to this [`SendHandle`] and try to
    /// resend it.
    pub async fn unwedge(&self) -> Result<(), RoomSendQueueError> {
        let room = &self.room.inner;

        // If we have media handles, try to unwedge them.
        //
        // It's fine to always do it to _all_ the transaction IDs at once,
        // because only one of the three requests will be active at the same
        // time, i.e. only one entry will be updated in the store. The other two
        // are either done, or dependent requests.

        for handles in &self.media_handles {
            room.queue
                .mark_as_unwedged(&handles.upload_file_txn)
                .await
                .map_err(RoomSendQueueError::StorageError)?;

            if let Some(txn) = &handles.upload_thumbnail_txn {
                room.queue.mark_as_unwedged(txn).await.map_err(RoomSendQueueError::StorageError)?;
            }
        }

        self.room.unwedge_request(&self.transaction_id).await
    }

    /// Send a reaction to the event as soon as it's sent.
    ///
    /// If returning `Ok(None)`; this means the reaction couldn't be sent
    /// because the event is already a remote one.
    #[instrument(skip(self), fields(room_id = %self.room.inner.room.room_id(), txn_id = %self.transaction_id))]
    pub async fn react(
        &self,
        key: String,
    ) -> Result<Option<SendHandle>, RoomSendQueueStorageError> {
        trace!("received an intent to react");

        let created_at = MilliSecondsSinceUnixEpoch::now();
        if let Some(reaction_txn_id) =
            self.room.inner.queue.react(&self.transaction_id, key.clone(), created_at).await?
        {
            trace!("successfully queued react");

            // Wake up the queue, in case the room was asleep before the
            // sending.
            self.room.inner.notifier.notify_one();

            // Propagate a new local event.
            let send_handle = SendHandle {
                room: self.room.clone(),
                transaction_id: reaction_txn_id.clone().into(),
                media_handles: vec![],
                created_at,
            };

            self.room.send_update(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
                // Note: we do want to use the `txn_id` we're going to use for
                // the reaction, not the one for the event we're reacting to.
                transaction_id: reaction_txn_id.into(),
                content: LocalEchoContent::React {
                    key,
                    send_handle: send_handle.clone(),
                    applies_to: self.transaction_id.clone(),
                },
            }));

            Ok(Some(send_handle))
        } else {
            debug!("local echo doesn't exist anymore, can't react");
            Ok(None)
        }
    }
}

/// The files a message refers to.
fn message_media_sources(message: &RoomMessageEventContent) -> Vec<MediaSource> {
    fn of(source: &MediaSource, thumbnail: Option<&MediaSource>) -> Vec<MediaSource> {
        std::iter::once(source.clone()).chain(thumbnail.cloned()).collect()
    }
    match &message.msgtype {
        MessageType::Image(c) => {
            of(&c.source, c.info.as_ref().and_then(|i| i.thumbnail_source.as_ref()))
        }
        MessageType::Video(c) => {
            of(&c.source, c.info.as_ref().and_then(|i| i.thumbnail_source.as_ref()))
        }
        MessageType::File(c) => {
            of(&c.source, c.info.as_ref().and_then(|i| i.thumbnail_source.as_ref()))
        }
        MessageType::Audio(c) => of(&c.source, None),
        #[cfg(feature = "unstable-msc4274")]
        MessageType::Gallery(c) => {
            use ruma::events::room::message::GalleryItemType;
            c.itemtypes
                .iter()
                .flat_map(|item| match item {
                    GalleryItemType::Image(c) => {
                        of(&c.source, c.info.as_ref().and_then(|i| i.thumbnail_source.as_ref()))
                    }
                    GalleryItemType::Video(c) => {
                        of(&c.source, c.info.as_ref().and_then(|i| i.thumbnail_source.as_ref()))
                    }
                    GalleryItemType::File(c) => {
                        of(&c.source, c.info.as_ref().and_then(|i| i.thumbnail_source.as_ref()))
                    }
                    GalleryItemType::Audio(c) => of(&c.source, None),
                    _ => Vec::new(),
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The files a dependent request names: those of its upload or its local
/// echo, as they are cached before the upload, and those its parent request
/// uploaded, as they are cached after it.
fn dependent_media_sources(dependent: &DependentQueuedRequest) -> Vec<MediaSource> {
    let mut sources = match &dependent.kind {
        DependentQueuedRequestKind::UploadFileOrThumbnail { cache_key, .. } => {
            vec![cache_key.source.clone()]
        }
        DependentQueuedRequestKind::FinishUpload { local_echo, .. } => {
            message_media_sources(local_echo)
        }
        #[cfg(feature = "unstable-msc4274")]
        DependentQueuedRequestKind::FinishGallery { local_echo, .. } => {
            message_media_sources(local_echo)
        }
        _ => Vec::new(),
    };
    if let Some(SentRequestKey::Media(info)) = &dependent.parent_key {
        sources.push(info.file.clone());
        sources.extend(info.thumbnail.clone());
        #[cfg(feature = "unstable-msc4274")]
        for accumulated in &info.accumulated {
            sources.push(accumulated.file.clone());
            sources.extend(accumulated.thumbnail.clone());
        }
    }
    sources
}

/// Whether a queued request is an event the user composed, as opposed to a
/// redaction or a reaction.
///
/// A reaction is queued as a dependent request at first, but graduates into a
/// request of its own, under the same transaction id, once the event it
/// applies to has been sent; so being an event is not enough to tell the two
/// apart.
fn is_own_event_request(request: &QueuedRequest) -> bool {
    request.as_event().is_some_and(|content| {
        TimelineEventType::from(content.raw().1) != TimelineEventType::Reaction
    })
}

/// Added for Dirac: what the queue keeps as the error of a request that was
/// given up on as too old ([`SendHandle::give_up`]). Unlike a refusal, it says
/// nothing about whether an earlier attempt reached the homeserver.
pub const GIVEN_UP: &str = "not sent within seven days";

/// Added for Dirac: whether a request failed as it is held back here, for the
/// room's encryption or for somebody's identity: this attempt never left.
fn is_held_here(error: &QueueWedgeError) -> bool {
    matches!(
        error,
        QueueWedgeError::EncryptionHeld { .. } | QueueWedgeError::IdentityViolations { .. }
    )
}

fn was_given_up(error: &QueueWedgeError) -> bool {
    matches!(error, QueueWedgeError::GenericApiError { msg } if msg == GIVEN_UP)
}

/// Added for Dirac: whether a request failed for good, so that the homeserver
/// does not have it. An expired sign-in says nothing of an earlier try.
fn was_refused(error: &QueueWedgeError) -> bool {
    !was_given_up(error)
        && !is_held_here(error)
        && !matches!(error, QueueWedgeError::ExpiredAccessToken)
}

/// From a given source of [`DependentQueuedRequest`], return only the most
/// meaningful, i.e. the ones that wouldn't be overridden after applying the
/// others.
fn canonicalize_dependent_requests(
    dependent: &[DependentQueuedRequest],
) -> Vec<DependentQueuedRequest> {
    let mut by_txn = HashMap::<OwnedTransactionId, Vec<&DependentQueuedRequest>>::new();

    for d in dependent {
        let prevs = by_txn.entry(d.parent_transaction_id.clone()).or_default();

        if prevs.iter().any(|prev| {
            matches!(prev.kind, DependentQueuedRequestKind::RedactEventWithReason { .. })
        }) {
            // The parent event has already been flagged for redaction, don't
            // consider the other dependent events.
            continue;
        }

        match &d.kind {
            DependentQueuedRequestKind::EditEvent { .. } => {
                // Replace any previous edit with this one.
                if let Some(prev_edit) = prevs
                    .iter_mut()
                    .find(|prev| matches!(prev.kind, DependentQueuedRequestKind::EditEvent { .. }))
                {
                    *prev_edit = d;
                } else {
                    prevs.insert(0, d);
                }
            }

            DependentQueuedRequestKind::UploadFileOrThumbnail { .. }
            | DependentQueuedRequestKind::FinishUpload { .. }
            | DependentQueuedRequestKind::ReactEvent { .. } => {
                // These requests can't be canonicalized, push them as is.
                prevs.push(d);
            }

            #[cfg(feature = "unstable-msc4274")]
            DependentQueuedRequestKind::FinishGallery { .. } => {
                // This request can't be canonicalized, push it as is.
                prevs.push(d);
            }

            DependentQueuedRequestKind::RedactEventWithReason { .. } => {
                // Remove every other dependent action.
                prevs.clear();
                prevs.push(d);
            }
        }
    }

    by_txn.into_values().flat_map(|entries| entries.into_iter().cloned()).collect()
}

/// Changed for Dirac: with the transaction ID it was sent with, as the
/// homeserver gives it back to this device, so that a timeline which has not
/// heard yet that the event was sent tells it from another one.
fn build_timeline_event(
    event_id: &EventId,
    transaction_id: &TransactionId,
    now: UInt,
    sender: &UserId,
    event_type: &str,
    content: Box<serde_json::value::RawValue>,
) -> serde_json::Value {
    serde_json::json!({
        "event_id": event_id,
        "origin_server_ts": now,
        "sender": sender,
        "type": event_type,
        "content": content,
        "unsigned": { "transaction_id": transaction_id },
    })
}

fn build_redaction_event(
    event_id: &EventId,
    now: UInt,
    sender: &UserId,
    redacts: &EventId,
    reason: Option<&str>,
    content_field_redacts: bool,
) -> serde_json::Value {
    let mut event = serde_json::json!({
        "event_id": event_id,
        "origin_server_ts": now,
        "sender": sender,
        "type": TimelineEventType::RoomRedaction,
        "content": {},
    });

    if content_field_redacts {
        event["content"]["redacts"] = redacts.to_string().into();
    } else {
        event["redacts"] = redacts.to_string().into();
    }

    if let Some(reason) = reason {
        event["content"]["reason"] = reason.into();
    }

    event
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use std::{assert_matches, sync::Arc, time::Duration};

    use matrix_sdk_base::store::{
        ChildTransactionId, DependentQueuedRequest, DependentQueuedRequestKind,
        SerializableEventContent,
    };
    use matrix_sdk_test::{JoinedRoomBuilder, SyncResponseBuilder, TestRoom, User, async_test};
    use ruma::{
        MilliSecondsSinceUnixEpoch, TransactionId, UInt,
        api::error::UnknownTokenErrorData,
        event_id,
        events::{AnyMessageLikeEventContent, room::message::RoomMessageEventContent},
        room_id,
    };
    use strass::assert_let;

    use super::{
        RoomSendQueueUpdate, build_redaction_event, build_timeline_event,
        canonicalize_dependent_requests,
    };
    use crate::{
        SessionChange,
        test_utils::{client::MockClientBuilder, mocks::MatrixMockServer},
    };

    /// Dirac: nothing is kept in memory of a message that is given up, whether
    /// it was tried or never left.
    #[async_test]
    async fn test_nothing_is_kept_of_a_message_given_up() {
        let mock = MatrixMockServer::new().await;
        let client = mock.client_builder().build().await;
        let room = mock.sync_joined_room(&client, room_id!("!a:b.c")).await;
        mock.mock_room_state_encryption().plain().mount().await;
        mock.mock_room_send().error500().mount().await;
        let queue = room.send_queue();
        let text = |body: &str| RoomMessageEventContent::text_plain(body).into();
        let tried = queue.send(text("tried")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let never_left = queue.send(text("never left")).await.unwrap();
        let kept = &queue.inner.queue;
        assert!(kept.tried.lock().contains_key(tried.transaction_id()));
        assert!(kept.unsent.lock().contains(never_left.transaction_id()));

        assert!(tried.abort_if_wedged_or_queued().await.unwrap());
        assert!(never_left.abort_if_wedged_or_queued().await.unwrap());
        assert!(kept.tried.lock().is_empty());
        assert!(kept.unsent.lock().is_empty());
    }

    /// Dirac: a redaction depending on an event being sent is listed, and
    /// names the event once the event was sent.
    #[async_test]
    async fn test_waiting_redactions_include_dependent_ones() {
        let client = MockClientBuilder::new(None).build().await;
        let room_id = room_id!("!waiting:localhost");
        let store = client.state_store();
        let parent = TransactionId::new();
        store
            .save_send_queue_request(
                room_id,
                parent.clone(),
                MilliSecondsSinceUnixEpoch::now(),
                SerializableEventContent::new(&RoomMessageEventContent::text_plain("hi").into())
                    .unwrap()
                    .into(),
                0,
            )
            .await
            .unwrap();
        store
            .save_send_queue_request(
                room_id,
                TransactionId::new(),
                MilliSecondsSinceUnixEpoch::now(),
                matrix_sdk_base::store::QueuedRequestKind::Redaction {
                    redacts: event_id!("$sent").to_owned(),
                    reason: None,
                },
                0,
            )
            .await
            .unwrap();
        let child = ChildTransactionId::new();
        store
            .save_dependent_queued_request(
                room_id,
                &parent,
                child.clone(),
                MilliSecondsSinceUnixEpoch::now(),
                DependentQueuedRequestKind::RedactEventWithReason { reason: None },
            )
            .await
            .unwrap();

        let waiting = client.send_queue().waiting_redactions().await.unwrap();
        assert_eq!(waiting.len(), 2);
        assert!(waiting.iter().any(|w| w.redacts.as_deref() == Some(event_id!("$sent"))));
        let dependent = waiting.iter().find(|w| *w.transaction_id == *child).unwrap();
        assert_eq!(dependent.redacts, None);

        store
            .mark_dependent_queued_requests_as_ready(
                room_id,
                &parent,
                matrix_sdk_base::store::SentRequestKey::Event {
                    event_id: event_id!("$parent").to_owned(),
                    event: ruma::serde::Raw::new(&AnyMessageLikeEventContent::RoomMessage(
                        RoomMessageEventContent::text_plain("hi"),
                    ))
                    .unwrap(),
                    event_type: "m.room.message".to_owned(),
                },
            )
            .await
            .unwrap();
        let waiting = client.send_queue().waiting_redactions().await.unwrap();
        let dependent = waiting.iter().find(|w| *w.transaction_id == *child).unwrap();
        assert_eq!(dependent.redacts.as_deref(), Some(event_id!("$parent")));

        // A store that cannot be read is an error, never an empty list; read
        // again, it lists them.
        client.send_queue().fail_next_reads(2);
        assert!(client.send_queue().waiting_redactions().await.is_err());
        assert!(client.send_queue().local_echoes().await.is_err());
        assert_eq!(client.send_queue().waiting_redactions().await.unwrap().len(), 2);
    }

    #[test]
    fn test_canonicalize_dependent_events_created_at() {
        // Test to ensure the created_at field is being serialized and retrieved
        // correctly.
        let txn = TransactionId::new();
        let created_at = MilliSecondsSinceUnixEpoch::now();

        let edit = DependentQueuedRequest {
            own_transaction_id: ChildTransactionId::new(),
            parent_transaction_id: txn.clone(),
            kind: DependentQueuedRequestKind::EditEvent {
                new_content: SerializableEventContent::new(
                    &RoomMessageEventContent::text_plain("edit").into(),
                )
                .unwrap(),
                extra_content: None,
            },
            parent_key: None,
            created_at,
        };

        let res = canonicalize_dependent_requests(&[edit]);

        assert_eq!(res.len(), 1);
        assert_let!(DependentQueuedRequestKind::EditEvent { new_content, .. } = &res[0].kind);
        assert_let!(
            AnyMessageLikeEventContent::RoomMessage(msg) = new_content.deserialize().unwrap()
        );
        assert_eq!(msg.body(), "edit");
        assert_eq!(res[0].parent_transaction_id, txn);
        assert_eq!(res[0].created_at, created_at);
    }

    #[async_test]
    async fn test_client_no_cycle_with_send_queue() {
        for enabled in [true, false] {
            let client = MockClientBuilder::new(None).build().await;
            let weak_client = client.downgrade();

            {
                let mut sync_response_builder = SyncResponseBuilder::new();

                let room_id = TestRoom::Default;

                // Make sure the client knows about the room.
                client
                    .base_client()
                    .receive_sync_response(
                        sync_response_builder
                            .add_joined_room(JoinedRoomBuilder::new(room_id))
                            .build_sync_response(),
                    )
                    .await
                    .unwrap();

                let room = client.get_room(room_id.into()).unwrap();
                let q = room.send_queue();

                let _watcher = q.subscribe().await;

                client.send_queue().set_enabled(enabled).await;
            }

            drop(client);

            // Give a bit of time for background tasks to die.
            tokio::time::sleep(Duration::from_millis(500)).await;

            // The weak client must be the last reference to the client now.
            let client = weak_client.get();
            assert!(
                client.is_none(),
                "too many strong references to the client: {}",
                Arc::strong_count(&client.unwrap().inner)
            );
        }
    }

    #[test]
    fn test_canonicalize_dependent_events_smoke_test() {
        // Smoke test: canonicalizing a single dependent event returns it.
        let txn = TransactionId::new();

        let edit = DependentQueuedRequest {
            own_transaction_id: ChildTransactionId::new(),
            parent_transaction_id: txn.clone(),
            kind: DependentQueuedRequestKind::EditEvent {
                new_content: SerializableEventContent::new(
                    &RoomMessageEventContent::text_plain("edit").into(),
                )
                .unwrap(),
                extra_content: None,
            },
            parent_key: None,
            created_at: MilliSecondsSinceUnixEpoch::now(),
        };
        let res = canonicalize_dependent_requests(&[edit]);

        assert_eq!(res.len(), 1);
        assert_matches!(&res[0].kind, DependentQueuedRequestKind::EditEvent { .. });
        assert_eq!(res[0].parent_transaction_id, txn);
        assert!(res[0].parent_key.is_none());
    }

    #[test]
    fn test_canonicalize_dependent_events_redaction_preferred() {
        // A redaction is preferred over any other kind of dependent event.
        let txn = TransactionId::new();

        let mut inputs = Vec::with_capacity(100);
        let redact = DependentQueuedRequest {
            own_transaction_id: ChildTransactionId::new(),
            parent_transaction_id: txn.clone(),
            kind: DependentQueuedRequestKind::RedactEventWithReason { reason: None },
            parent_key: None,
            created_at: MilliSecondsSinceUnixEpoch::now(),
        };

        let edit = DependentQueuedRequest {
            own_transaction_id: ChildTransactionId::new(),
            parent_transaction_id: txn.clone(),
            kind: DependentQueuedRequestKind::EditEvent {
                new_content: SerializableEventContent::new(
                    &RoomMessageEventContent::text_plain("edit").into(),
                )
                .unwrap(),
                extra_content: None,
            },
            parent_key: None,
            created_at: MilliSecondsSinceUnixEpoch::now(),
        };

        inputs.push({
            let mut edit = edit.clone();
            edit.own_transaction_id = ChildTransactionId::new();
            edit
        });

        inputs.push(redact);

        for _ in 0..98 {
            let mut edit = edit.clone();
            edit.own_transaction_id = ChildTransactionId::new();
            inputs.push(edit);
        }

        let res = canonicalize_dependent_requests(&inputs);

        assert_eq!(res.len(), 1);
        assert_matches!(&res[0].kind, DependentQueuedRequestKind::RedactEventWithReason { .. });
        assert_eq!(res[0].parent_transaction_id, txn);
    }

    #[test]
    fn test_canonicalize_dependent_events_last_edit_preferred() {
        let parent_txn = TransactionId::new();

        // The latest edit of a list is always preferred.
        let inputs = (0..10)
            .map(|i| DependentQueuedRequest {
                own_transaction_id: ChildTransactionId::new(),
                parent_transaction_id: parent_txn.clone(),
                kind: DependentQueuedRequestKind::EditEvent {
                    new_content: SerializableEventContent::new(
                        &RoomMessageEventContent::text_plain(format!("edit{i}")).into(),
                    )
                    .unwrap(),
                    extra_content: None,
                },
                parent_key: None,
                created_at: MilliSecondsSinceUnixEpoch::now(),
            })
            .collect::<Vec<_>>();

        let txn = inputs[9].parent_transaction_id.clone();

        let res = canonicalize_dependent_requests(&inputs);

        assert_eq!(res.len(), 1);
        assert_let!(DependentQueuedRequestKind::EditEvent { new_content, .. } = &res[0].kind);
        assert_let!(
            AnyMessageLikeEventContent::RoomMessage(msg) = new_content.deserialize().unwrap()
        );
        assert_eq!(msg.body(), "edit9");
        assert_eq!(res[0].parent_transaction_id, txn);
    }

    #[test]
    fn test_canonicalize_multiple_local_echoes() {
        let txn1 = TransactionId::new();
        let txn2 = TransactionId::new();

        let child1 = ChildTransactionId::new();
        let child2 = ChildTransactionId::new();

        let inputs = vec![
            // This one pertains to txn1.
            DependentQueuedRequest {
                own_transaction_id: child1.clone(),
                kind: DependentQueuedRequestKind::RedactEventWithReason { reason: None },
                parent_transaction_id: txn1.clone(),
                parent_key: None,
                created_at: MilliSecondsSinceUnixEpoch::now(),
            },
            // This one pertains to txn2.
            DependentQueuedRequest {
                own_transaction_id: child2,
                kind: DependentQueuedRequestKind::EditEvent {
                    new_content: SerializableEventContent::new(
                        &RoomMessageEventContent::text_plain("edit").into(),
                    )
                    .unwrap(),
                    extra_content: None,
                },
                parent_transaction_id: txn2.clone(),
                parent_key: None,
                created_at: MilliSecondsSinceUnixEpoch::now(),
            },
        ];

        let res = canonicalize_dependent_requests(&inputs);

        // The canonicalization shouldn't depend per event id.
        assert_eq!(res.len(), 2);

        for dependent in res {
            if dependent.own_transaction_id == child1 {
                assert_eq!(dependent.parent_transaction_id, txn1);
                assert_matches!(
                    dependent.kind,
                    DependentQueuedRequestKind::RedactEventWithReason { .. }
                );
            } else {
                assert_eq!(dependent.parent_transaction_id, txn2);
                assert_matches!(dependent.kind, DependentQueuedRequestKind::EditEvent { .. });
            }
        }
    }

    #[test]
    fn test_canonicalize_reactions_after_edits() {
        // Sending reactions should happen after edits to a given event.
        let txn = TransactionId::new();

        let react_id = ChildTransactionId::new();
        let react = DependentQueuedRequest {
            own_transaction_id: react_id.clone(),
            kind: DependentQueuedRequestKind::ReactEvent { key: "🧠".to_owned() },
            parent_transaction_id: txn.clone(),
            parent_key: None,
            created_at: MilliSecondsSinceUnixEpoch::now(),
        };

        let edit_id = ChildTransactionId::new();
        let edit = DependentQueuedRequest {
            own_transaction_id: edit_id.clone(),
            kind: DependentQueuedRequestKind::EditEvent {
                new_content: SerializableEventContent::new(
                    &RoomMessageEventContent::text_plain("edit").into(),
                )
                .unwrap(),
                extra_content: None,
            },
            parent_transaction_id: txn,
            parent_key: None,
            created_at: MilliSecondsSinceUnixEpoch::now(),
        };

        let res = canonicalize_dependent_requests(&[react, edit]);

        assert_eq!(res.len(), 2);
        assert_eq!(res[0].own_transaction_id, edit_id);
        assert_eq!(res[1].own_transaction_id, react_id);
    }

    #[async_test]
    async fn test_request_wedged_by_a_rejected_token_is_unwedged_on_lag() {
        let mock = MatrixMockServer::new().await;
        let client = mock.client_builder().build().await;
        let room = mock.sync_default_joined_room(&client).await;

        let q = room.send_queue();
        let (_, mut watch) = q.subscribe().await.unwrap();

        mock.mock_room_state_encryption().plain().mount().await;
        mock.mock_room_send().error_unknown_token(false).mock_once().mount().await;
        mock.mock_room_send().ok(event_id!("$42")).mock_once().mount().await;

        q.send(RoomMessageEventContent::text_plain("hello").into()).await.unwrap();

        assert_let!(Ok(RoomSendQueueUpdate::NewLocalEvent(_)) = watch.recv().await);
        assert_let!(
            Ok(RoomSendQueueUpdate::SendError { is_recoverable: false, .. }) = watch.recv().await
        );

        // The token gets refreshed, then rejected again before the send queue
        // gets to see the refresh, so all it sees is a lag.
        let sender = &client.auth_ctx().session_change_sender;
        sender.send(SessionChange::TokensRefreshed).unwrap();
        sender.send(SessionChange::UnknownToken(UnknownTokenErrorData::new())).unwrap();

        // Which is still enough for the request to be retried.
        assert_let!(Ok(RoomSendQueueUpdate::RetryEvent { .. }) = watch.recv().await);
        assert_let!(Ok(RoomSendQueueUpdate::SentEvent { .. }) = watch.recv().await);
    }

    #[test]
    fn test_build_timeline_event() {
        let content = serde_json::value::to_raw_value(&serde_json::json!({
            "msgtype": "m.text",
            "body": "some text",
        }))
        .unwrap();

        let now = UInt::new(1_700_000_000_000).unwrap();

        let event = build_timeline_event(
            event_id!("$123"),
            "txn".into(),
            now,
            User::Bob.into(),
            "m.room.message",
            content,
        );

        assert_eq!(event["event_id"], "$123");
        assert_eq!(event["origin_server_ts"].as_u64(), Some(now.into()));
        assert_eq!(event["sender"], User::Bob);
        assert_eq!(event["type"], "m.room.message");
        assert_eq!(event["content"]["msgtype"], "m.text");
        assert_eq!(event["content"]["body"], "some text");
        assert_eq!(event["unsigned"]["transaction_id"], "txn");
    }

    #[test]
    fn test_build_redaction_event_no_content_field_redacts() {
        let now = UInt::new(1_700_000_000_000).unwrap();

        let event = build_redaction_event(
            event_id!("$123"),
            now,
            User::Alice.into(),
            event_id!("$1234"),
            Some("reason"),
            false,
        );

        assert_eq!(event["event_id"], "$123");
        assert_eq!(event["origin_server_ts"].as_u64(), Some(now.into()));
        assert_eq!(event["sender"], User::Alice);
        assert_eq!(event["type"], "m.room.redaction");
        assert_eq!(event["redacts"], "$1234");
        assert_eq!(event["content"]["reason"], "reason");
    }

    #[test]
    fn test_build_redaction_event_content_field_redacts() {
        let now = UInt::new(1_700_000_000_000).unwrap();

        let event = build_redaction_event(
            event_id!("$123"),
            now,
            User::Alice.into(),
            event_id!("$1234"),
            Some("reason"),
            true,
        );

        assert_eq!(event["event_id"], "$123");
        assert_eq!(event["origin_server_ts"].as_u64(), Some(now.into()));
        assert_eq!(event["sender"], User::Alice);
        assert_eq!(event["type"], "m.room.redaction");
        assert_eq!(event["content"]["redacts"], "$1234");
        assert_eq!(event["content"]["reason"], "reason");
    }
}
