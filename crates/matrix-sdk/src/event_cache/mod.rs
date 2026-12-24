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

//! The event cache is an abstraction layer, sitting between the Rust SDK and a
//! final client, that acts as a global observer of all the rooms, gathering and
//! inferring some extra useful information about each room. In particular, this
//! doesn't require subscribing to a specific room to get access to this
//! information.
//!
//! It's intended to be fast, robust and easy to maintain, having learned from
//! previous endeavours at implementing middle to high level features elsewhere
//! in the SDK, notably in the UI's Timeline object.
//!
//! See the [github issue](https://github.com/matrix-org/matrix-rust-sdk/issues/3058) for more
//! details about the historical reasons that led us to start writing this.

#![forbid(missing_docs)]

#[cfg(not(target_family = "wasm"))]
use std::collections::VecDeque;
#[cfg(not(target_family = "wasm"))]
use std::sync::atomic::AtomicUsize;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    num::NonZeroUsize,
    ops::Deref,
    sync::{
        Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, Ordering},
    },
};

use matrix_sdk_base::{
    cross_process_lock::{CrossProcessLockError, MappedCrossProcessLockState},
    deserialized_responses::ThreadSummary,
    event_cache::{
        Event,
        store::{EventCacheStoreError, EventCacheStoreLock},
        thread::{CountedReplies, ThreadInfo},
    },
    linked_chunk::lazy_loader::LazyLoaderError,
    sync::RoomUpdates,
    task_monitor::BackgroundTaskHandle,
};
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_common::serde_helpers::extract_redaction_target;
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_common::sleep::sleep;
#[cfg(feature = "e2e-encryption")]
use ruma::time::Instant;
use ruma::{EventId, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId};
use tokio::sync::{
    OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock,
    broadcast::{Receiver, Sender, channel},
    mpsc,
};
use tracing::{debug, info, instrument, trace};

#[cfg(feature = "e2e-encryption")]
use crate::room::MessagesOptions;
use crate::{
    Client,
    client::{ClientInner, WeakClient},
    event_cache::caches::room::LinkedChunkUpdateSender,
    paginators::PaginatorError,
    room::{ListThreadsOptions, WeakRoom},
};

pub(crate) mod back_pagination_queue;
mod bundles;
mod caches;
mod deduplicator;
// Changed for Dirac: the media of a deleted event leaves the media store.
pub mod media;
mod persistence;
#[cfg(feature = "e2e-encryption")]
mod redecryptor;
mod search_backfill;
mod states;
mod tasks;
mod thread_gaps;

#[cfg(feature = "e2e-encryption")]
pub use redecryptor::{DecryptionRetryRequest, RedecryptorReport};

pub(crate) use self::caches::room::RFindMapOutcome;
pub use self::{
    back_pagination_queue::BackPaginationQueue,
    caches::{
        TimelineVectorDiffs,
        event_focused::{EventFocusThreadMode, EventFocusedCache, EventFocusedCacheKey},
        event_linked_chunk::InnerGap,
        pagination::{BackPaginationOutcome, PaginationStatus},
        pinned_events::PinnedEventsCache,
        room::{
            RoomEventCache, RoomEventCacheGapFilled, RoomEventCacheGenericUpdate,
            RoomEventCacheUpdate,
            pagination::{GapFill, RoomPagination},
        },
        subscriber::{EventCacheHold, Subscriber},
        thread::{ThreadEventCache, ThreadEventCacheUpdate, pagination::ThreadPagination},
    },
    search_backfill::SearchBackfillStrategy,
};
use self::{
    caches::{Caches, room::RoomEventCacheLinkedChunkUpdate, subscriber::AutoShrinkMessage},
    states::StateLock,
};

/// An error observed in the [`EventCache`].
#[derive(thiserror::Error, Clone, Debug)]
pub enum EventCacheError {
    /// Room cache is not found.
    #[error("Room cache `{room_id}` is not found.")]
    RoomNotFound {
        /// The room ID.
        room_id: OwnedRoomId,
    },

    /// Thread cache is not found.
    #[error("Thread cache `{thread_id}` of room `{room_id}` is not found.")]
    ThreadNotFound {
        /// The room ID of the thread.
        room_id: OwnedRoomId,

        /// The thread root event ID.
        thread_id: OwnedEventId,
    },

    /// Pinned-events cache are not found.
    #[error("Pinned-events cache for room `{room_id}` are not found.")]
    PinnedEventsNotFound {
        /// The room ID of the pinned-events.
        room_id: OwnedRoomId,
    },

    /// Event-focused cache is not found.
    #[error("Event-focused cache `{event_focused_id:?}` of room `{room_id}` is not found.")]
    EventFocusedNotFound {
        /// The room ID of the thread.
        room_id: OwnedRoomId,

        /// The thread root event ID.
        event_focused_id: EventFocusedCacheKey,
    },

    /// The room was reset while loading a focused context or page.
    #[error("The room changed while loading event history")]
    FocusInvalidated,

    /// A new cache was inserted at an occupied place, i.e. where an existing
    /// cache state was present.
    #[error("The state of a cache is not found")]
    CacheStateAlreadyExists,

    /// An error has been observed while back- or forward- paginating.
    #[error(transparent)]
    PaginationError(Arc<crate::Error>),

    /// An error has been observed while initiating an event-focused timeline.
    #[error(transparent)]
    InitialPaginationError(#[from] PaginatorError),

    /// An error happening when interacting with storage.
    #[error(transparent)]
    Storage(#[from] EventCacheStoreError),

    /// An error happening when attempting to (cross-process) lock storage.
    #[error(transparent)]
    LockingStorage(#[from] CrossProcessLockError),

    /// The [`EventCache`] owns a weak reference to the [`Client`] it pertains
    /// to. It's possible this weak reference points to nothing anymore, at
    /// times where we try to use the client.
    #[error("The owning client of the event cache has been dropped.")]
    ClientDropped,

    /// Changed for Dirac: the runtime ended, and cancelled a write of the
    /// event cache to its store before it was done.
    #[error("The runtime ended before a write of the event cache was done.")]
    WriteCancelled,

    /// An error happening when interacting with the [`LinkedChunk`]'s lazy
    /// loader.
    ///
    /// [`LinkedChunk`]: matrix_sdk_common::linked_chunk::LinkedChunk
    #[error(transparent)]
    LinkedChunkLoader(#[from] LazyLoaderError),

    /// An error happened when trying to load pinned events; none of them could
    /// be loaded, which would otherwise result in an empty pinned events list,
    /// incorrectly.
    #[error("Unable to load any of the pinned events.")]
    UnableToLoadPinnedEvents,

    /// An error happened when reading the metadata of a linked chunk, upon
    /// reload.
    #[error("the linked chunk metadata is invalid: {details}")]
    InvalidLinkedChunkMetadata {
        /// A string containing details about the error.
        details: String,
    },

    /// Changed for Dirac: the unread counts computed from the read receipts
    /// could not be saved with the room's info.
    #[error("the unread counts of the read receipts could not be saved: {0}")]
    ReadReceiptsNotSaved(Arc<matrix_sdk_base::StoreError>),

    /// Dirac: the redaction targets of decrypted events could not be kept.
    #[error("the redaction targets could not be kept: {0}")]
    RedactionTargets(Arc<matrix_sdk_base::StoreError>),

    /// Dirac: the record of a room's last gap could not be read or kept.
    #[error("the record of the room's last gap could not be read or kept: {0}")]
    RoomGaps(Arc<matrix_sdk_base::StoreError>),
}

/// A result using the [`EventCacheError`].
pub type Result<T> = std::result::Result<T, EventCacheError>;

/// Hold handles to the tasks spawn by a [`EventCache`].
pub struct EventCacheDropHandles {
    /// Task that listens to updates to the user's ignored list.
    ignore_user_list_update_task: BackgroundTaskHandle,

    /// The task used to automatically shrink the linked chunks.
    auto_shrink_linked_chunk_task: BackgroundTaskHandle,

    /// A background task listening to room and send queue updates, and
    /// automatically subscribing the user to threads when needed, based on the
    /// semantics of MSC4306.
    ///
    /// One important constraint is that there is only one such task per
    /// [`EventCache`], so it does listen to _all_ rooms at the same time.
    thread_subscriber_task: BackgroundTaskHandle,

    /// A background task listening to room updates, and automatically handling
    /// search index operations add/remove/edit depending on the event type.
    ///
    /// One important constraint is that there is only one such task per
    /// [`EventCache`], so it does listen to _all_ rooms at the same time.
    #[cfg(feature = "experimental-search")]
    search_indexing_task: BackgroundTaskHandle,

    /// The task used to automatically redecrypt UTDs.
    #[cfg(feature = "e2e-encryption")]
    redecryptor: OnceLock<redecryptor::Redecryptor>,

    /// Whether [`EventCacheDropHandles::abort_all`] has been called, in which
    /// case no task must be spawned anymore.
    is_shut_down: AtomicBool,
}

impl EventCacheDropHandles {
    fn new(
        event_cache_inner: &Arc<EventCacheInner>,
        event_cache_config: RwLockReadGuard<'_, EventCacheConfig>,
        auto_shrink_receiver: mpsc::Receiver<AutoShrinkMessage>,
        #[cfg(feature = "experimental-search")] search_index_receiver: mpsc::UnboundedReceiver<(
            OwnedRoomId,
            Vec<matrix_sdk_base::event_cache::Event>,
        )>,
        client: Client,
    ) -> Self {
        let task_monitor = client.task_monitor();

        let ignore_user_list_update_task = task_monitor
            .spawn_infinite_task(
                "event_cache::ignore_user_list_update_task",
                tasks::ignore_user_list_update_task(
                    event_cache_inner.clone(),
                    client.subscribe_to_ignore_user_list_changes(),
                ),
            )
            .abort_on_drop();

        let auto_shrink_linked_chunk_task = task_monitor
            .spawn_infinite_task(
                "event_cache::auto_shrink_linked_chunk_task",
                tasks::auto_shrink_linked_chunk_task(
                    Arc::downgrade(event_cache_inner),
                    auto_shrink_receiver,
                ),
            )
            .abort_on_drop();

        let thread_subscriber_task = client
            .task_monitor()
            .spawn_infinite_task(
                "event_cache::thread_subscriber",
                tasks::thread_subscriber_task(
                    event_cache_inner.client.clone(),
                    event_cache_inner.linked_chunk_update_sender.clone(),
                    event_cache_inner.thread_subscriber_sender.clone(),
                ),
            )
            .abort_on_drop();

        #[cfg(feature = "experimental-search")]
        let search_indexing_task = client
            .task_monitor()
            .spawn_infinite_task(
                "event_cache::search_indexing",
                tasks::search_indexing_task(
                    event_cache_inner.client.clone(),
                    search_index_receiver,
                ),
            )
            .abort_on_drop();

        if event_cache_inner.enable_automatic_back_pagination {
            // Deferred initialization of the shared back-pagination queue.
            trace!("spawning the back-pagination queue");
            let max_concurrent = event_cache_config.max_concurrent_back_paginations;

            event_cache_inner.back_pagination_queue.get_or_init(|| {
                BackPaginationQueue::new(
                    Arc::downgrade(event_cache_inner),
                    max_concurrent,
                    task_monitor,
                )
            });
        } else {
            trace!("back-pagination queue is disabled");
        }

        Self {
            ignore_user_list_update_task,
            auto_shrink_linked_chunk_task,
            // It is initialised with `EventCache::initialise_redecryptor`. See this method to learn
            // more.
            #[cfg(feature = "e2e-encryption")]
            redecryptor: OnceLock::new(),
            thread_subscriber_task,
            #[cfg(feature = "experimental-search")]
            search_indexing_task,
            is_shut_down: AtomicBool::new(false),
        }
    }

    /// Abort all the tasks, and prevent new ones from being spawned.
    fn abort_all(&self) {
        self.is_shut_down.store(true, Ordering::SeqCst);

        self.ignore_user_list_update_task.abort();
        self.auto_shrink_linked_chunk_task.abort();
        self.thread_subscriber_task.abort();

        #[cfg(feature = "experimental-search")]
        self.search_indexing_task.abort();

        #[cfg(feature = "e2e-encryption")]
        if let Some(redecryptor) = self.redecryptor.get() {
            redecryptor.abort();
        }
    }
}

impl fmt::Debug for EventCacheDropHandles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventCacheDropHandles").finish_non_exhaustive()
    }
}

/// Changed for Dirac: how far [`EventCache::read_skipped_deletions`] got in
/// what a sync skipped.
#[cfg(feature = "e2e-encryption")]
#[derive(Clone, Debug)]
pub struct DeletionsReached {
    /// The token of the gap it reads back from.
    gap: String,
    step: DeletionsStep,
}

#[cfg(feature = "e2e-encryption")]
#[derive(Clone, Debug)]
enum DeletionsStep {
    /// Where the events held before the gap end is to be asked; how often the
    /// homeserver failed at it.
    Boundary { failures: u32 },
    /// The pages are read.
    Pages {
        /// Where the events held before end, if the homeserver said.
        until: Option<String>,
        /// The token of the page to read next.
        from: String,
        /// The tokens of the pages read.
        passed: HashSet<String>,
    },
    /// Every page is read, which is still to be recorded.
    Read,
    /// The homeserver's tokens lead in a circle: the gap stays, and is not
    /// read again by this client.
    Circle,
}

/// An event cache, providing lots of useful functionality for clients.
///
/// Cloning is shallow, and thus is cheap to do.
///
/// See also the module-level comment.
#[derive(Clone)]
pub struct EventCache {
    /// Reference to the inner cache.
    //
    // It's behind an `Arc` to provide a cheap clone.
    inner: Arc<EventCacheInner>,

    /// Handles to keep alive the tasks listening to updates.
    //
    // It's behind an `Arc` because this value is cloned and returned to callers
    // of some methods.
    drop_handles: Arc<EventCacheDropHandles>,
}

impl fmt::Debug for EventCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventCache").finish_non_exhaustive()
    }
}

impl EventCache {
    /// Create a new [`EventCache`] for the given client.
    pub(crate) fn new(
        client: &Arc<ClientInner>,
        event_cache_store: EventCacheStoreLock,
        enable_automatic_back_pagination: bool,
    ) -> Self {
        let (generic_update_sender, _) = channel(128);
        #[cfg(feature = "experimental-search")]
        let (search_index_sender, search_index_receiver) = mpsc::unbounded_channel();
        let linked_chunk_update_sender = LinkedChunkUpdateSender::new(
            #[cfg(feature = "experimental-search")]
            search_index_sender,
        );

        let weak_client = WeakClient::from_inner(client);
        let client =
            weak_client.get().expect("Unreachable: `client` is still alive, it can be upgraded");

        let (auto_shrink_sender, auto_shrink_receiver) = mpsc::channel(32);

        let (thread_subscriber_sender, _thread_subscriber_receiver) = channel(128);

        #[cfg(feature = "e2e-encryption")]
        let redecryption_channels = redecryptor::RedecryptorChannels::new();

        let inner = Arc::new(EventCacheInner {
            client: weak_client,
            config: StdRwLock::new(EventCacheConfig::default()),
            state: StateLock::new(event_cache_store),
            by_room: Default::default(),
            loaded_rooms: Default::default(),
            known_deleted: Default::default(),
            #[cfg(not(target_family = "wasm"))]
            room_lru: StdMutex::new(VecDeque::new()),
            #[cfg(not(target_family = "wasm"))]
            max_cached_rooms: AtomicUsize::new(DEFAULT_MAX_CACHED_ROOMS),
            auto_shrink_sender,
            generic_update_sender,
            linked_chunk_update_sender,
            #[cfg(feature = "e2e-encryption")]
            redecryption_channels,
            enable_automatic_back_pagination,
            back_pagination_queue: OnceLock::new(),
            thread_subscriber_sender,
        });

        let drop_handles = Arc::new(EventCacheDropHandles::new(
            &inner,
            inner.config.read().unwrap(),
            auto_shrink_receiver,
            #[cfg(feature = "experimental-search")]
            search_index_receiver,
            client,
        ));

        Self { inner, drop_handles }
    }

    /// Get a read-only handle to the global configuration of the
    /// [`EventCache`].
    pub fn config(&self) -> RwLockReadGuard<'_, EventCacheConfig> {
        self.inner.config.read().unwrap()
    }

    /// Get a writable handle to the global configuration of the [`EventCache`].
    pub fn config_mut(&self) -> RwLockWriteGuard<'_, EventCacheConfig> {
        self.inner.config.write().unwrap()
    }

    /// Initialise `Redecryptor`, aka R2D2.
    ///
    /// The `EventCache` is built when the `Client` is built. When a `Client` is
    /// built, the `OlmMachine` does not exist. Thus, `Redecryptor` will fail to
    /// start because it needs an `OlmMachine`. That's why this method exists:
    /// once the `OlmMachine` is created, this method is called to build
    /// `Redecryptor`. This usually happens in [`Client::activate`].
    ///
    /// This method initialises `Redecryptor` only once. Calling it several
    /// times will have no effect.
    ///
    /// It returns an error if the `Client` has been dropped.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) fn initialise_redecryptor(&self) -> Result<()> {
        if self.drop_handles.is_shut_down.load(Ordering::SeqCst) {
            tracing::debug!("The event cache has been shut down, not starting the redecryptor");
            return Ok(());
        }

        let client = self.inner.client()?;
        let receiver =
            self.inner.redecryption_channels.decryption_request_receiver.lock().take().expect(
                "We should have initialized the channel an subscribing should happen only once",
            );

        self.drop_handles.redecryptor.get_or_init(|| {
            redecryptor::Redecryptor::new(
                &client,
                Arc::downgrade(&self.inner),
                receiver,
                &self.inner.linked_chunk_update_sender,
            )
        });

        Ok(())
    }

    /// Stop all the background work of the event cache, for good.
    ///
    /// This is meant to be called once the session has ended, e.g. after a
    /// logout: the automatic back-paginations, the redecryption of UTDs, the
    /// search indexing and the other background tasks would otherwise keep
    /// running, and keep the [`Client`] alive, for a session that can't make
    /// any request anymore.
    ///
    /// The event cache can still be read, but nothing will update it in the
    /// background anymore.
    pub(crate) fn shut_down(&self) {
        info!("Shutting down the event cache");

        if let Some(back_pagination_queue) = self.inner.back_pagination_queue.get() {
            back_pagination_queue.shut_down();
        }

        self.drop_handles.abort_all();
    }

    /// Subscribes to updates that a thread subscription has been sent.
    ///
    /// For testing purposes only.
    #[cfg(feature = "testing")]
    pub fn subscribe_thread_subscriber_updates(&self) -> Receiver<()> {
        self.inner.thread_subscriber_sender.subscribe()
    }

    /// Handle [`RoomUpdates`], i.e. the entry point of the `EventCache` for
    /// receiving new updates.
    ///
    /// This method is `pub` because the `testing` feature is turned on.
    #[cfg(feature = "testing")]
    pub async fn handle_room_updates(&self, updates: RoomUpdates) -> Result<()> {
        self.inner.handle_room_updates(updates).await
    }

    /// Handle [`RoomUpdates`], i.e. the entry point of the `EventCache` for
    /// receiving new updates.
    ///
    /// This method is `pub(crate)` because the `testing` feature is turned off.
    #[cfg(not(feature = "testing"))]
    pub(crate) async fn handle_room_updates(&self, updates: RoomUpdates) -> Result<()> {
        self.inner.handle_room_updates(updates).await
    }

    /// Return a room-specific view over the [`EventCache`].
    pub async fn room(
        &self,
        room_id: &RoomId,
    ) -> Result<(RoomEventCache, Arc<EventCacheDropHandles>)> {
        let drop_handles = self.drop_handles.clone();

        let caches_for_room = self.inner.all_caches_for_room(room_id).await?;

        Ok((caches_for_room.room().clone(), drop_handles))
    }

    /// Return a thread-specific view over the [`EventCache`].
    ///
    /// Note: it is impossible to know if `thread_id` represents a valid thread
    /// identifier. It means it's possible to create a [`ThreadEventCache`] for
    /// an event that is not a thread root.
    pub async fn thread(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
    ) -> Result<(ThreadEventCache, Arc<EventCacheDropHandles>)> {
        let drop_handles = self.drop_handles.clone();

        let caches_for_room = self.inner.all_caches_for_room(room_id).await?;

        Ok((caches_for_room.thread(thread_id.to_owned()).await?.deref().clone(), drop_handles))
    }

    /// Return a pinned-events-specific view over the [`EventCache`].
    pub async fn pinned_events(
        &self,
        room_id: &RoomId,
    ) -> Result<(PinnedEventsCache, Arc<EventCacheDropHandles>)> {
        let drop_handles = self.drop_handles.clone();

        let caches_for_room = self.inner.all_caches_for_room(room_id).await?;

        Ok((caches_for_room.pinned_events().await?.clone(), drop_handles))
    }

    /// Return an event-focused view over the [`EventCache`].
    pub async fn event_focused(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
        thread_mode: EventFocusThreadMode,
        number_of_initial_events: u16,
    ) -> Result<(EventFocusedCache, Arc<EventCacheDropHandles>)> {
        let drop_handles = self.drop_handles.clone();

        // Drop the mapped by_room read guard before polling the request.
        // A queued writer otherwise blocks even lookups in unrelated rooms.
        let load = self
            .inner
            .all_caches_for_room(room_id)
            .await?
            .prepare_focus(event_id.to_owned(), thread_mode, number_of_initial_events)
            .await?;
        Ok((load.await?, drop_handles))
    }

    /// Get the [`ThreadInfo`] of a thread, if any.
    pub async fn thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
    ) -> Result<Option<ThreadInfo>> {
        let Some(client) = self.inner.client.get() else {
            return Ok(None);
        };

        // We can go directly on the store. I don't think we need to go through
        // the `State`, as the data cannot be outdated/dirty: the store
        // is the source of truth.
        let store = match client.event_cache_store().lock().await? {
            MappedCrossProcessLockState::Clean(store)
            | MappedCrossProcessLockState::Dirty(store) => store,
        };

        Ok(store.load_thread_info(room_id, thread_id, false).await?)
    }

    /// Changed for Dirac: keeps the summary a thread's root was given with
    /// (bundled by the homeserver) as what is known of the thread, unless its
    /// replies were counted already, so that the thread's summary does not
    /// depend on which copy of the root is loaded.
    ///
    /// Returns what is known of the thread then: a thread only heard of by its
    /// last replies is more than them.
    pub async fn remember_bundled_thread(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        summary: &ThreadSummary,
    ) -> Result<Option<ThreadInfo>> {
        let known = self.thread_info(room_id, thread_id).await?;
        if known.as_ref().is_some_and(|info| info.counted.is_some()) {
            return Ok(known);
        }
        if known.is_none() {
            let info = ThreadInfo {
                number_of_replies: summary.num_replies,
                latest_event: summary.latest_reply.clone(),
                counted: Some(CountedReplies {
                    replies: summary.num_replies,
                    latest: summary.latest_reply.clone(),
                }),
                ..Default::default()
            };
            let (room, _drop_handles) = self.room(room_id).await?;
            if room.keep_new_thread_info(thread_id, &info).await? {
                return Ok(Some(info));
            }
            // The thread was loaded meanwhile.
        }
        let (thread, _drop_handles) = self.thread(room_id, thread_id).await?;
        thread.take_bundled_summary(summary).await?;
        self.thread_info(room_id, thread_id).await
    }

    /// Changed for Dirac: which gap a sync left last in the room, by its token:
    /// another one says that a sync skipped part of the room since.
    pub async fn last_gap(&self, room_id: &RoomId) -> Result<Option<String>> {
        let weak_room = WeakRoom::new(self.inner.client.clone(), room_id.to_owned());
        Ok(thread_gaps::load(&weak_room).await?.token)
    }

    /// Changed for Dirac: asks the homeserver how many replies the threads of
    /// a room have, and the latest of each, if a sync skipped a part of the
    /// room since they were last asked for: replies may be among what it
    /// skipped, of threads whose summary is shown and whose events are not
    /// read. The summaries that changed are told as after a sync.
    ///
    /// The threads are those the homeserver lists first, until it lists some
    /// that did not change, and those whose root is loaded in the room.
    ///
    /// Returns whether it asked. After an error it asks again.
    pub async fn refresh_thread_summaries(&self, room_id: &RoomId) -> Result<bool> {
        const PAGE: u32 = 50;
        const MAX_PAGES: usize = 4;
        const MAX_ROOTS: usize = 20;

        let client = self.inner.client()?;
        let Some(room) = client.get_room(room_id) else { return Ok(false) };
        let weak_room = WeakRoom::new(self.inner.client.clone(), room_id.to_owned());
        let gap = thread_gaps::load(&weak_room).await?;
        let Some(token) = gap.token else { return Ok(false) };
        if gap.counted.as_ref() == Some(&token) {
            return Ok(false);
        }
        let pagination_error = |error| EventCacheError::PaginationError(Arc::new(error));

        // The newest first.
        let mut shown = Vec::new();
        for event in self.room(room_id).await?.0.events().await?.iter().rev() {
            if let Some(event_id) = event.event_id()
                && self
                    .thread_info(room_id, event_id)
                    .await?
                    .is_some_and(|info| info.number_of_replies > 0)
            {
                shown.push(event_id.to_owned());
            }
        }

        let mut from = None;
        for _ in 0..MAX_PAGES {
            let page = room
                .list_threads(ListThreadsOptions {
                    from: from.take(),
                    limit: Some(PAGE.into()),
                    ..Default::default()
                })
                .await
                .map_err(pagination_error)?;
            let mut changed = false;
            for root in &page.chunk {
                let Some(root_id) = root.event_id() else { continue };
                shown.retain(|shown| shown != root_id);
                changed |= self.take_fresh_root(room_id, root_id, root).await?;
            }
            from = page.prev_batch_token;
            if !changed || from.is_none() {
                break;
            }
        }

        for root_id in shown.iter().take(MAX_ROOTS) {
            match room.event(root_id, None).await {
                Ok(root) => {
                    self.take_fresh_root(room_id, root_id, &root).await?;
                }
                // The homeserver does not give this one.
                Err(error) if error.as_client_api_error().is_some() => {
                    debug!(%root_id, %error, "a thread's root could not be asked for");
                }
                Err(error) => return Err(pagination_error(error)),
            }
        }

        let (room_cache, _drop_handles) = self.room(room_id).await?;
        let _state = room_cache.state().write().await?;
        thread_gaps::record_counted(&weak_room, &token).await?;
        Ok(true)
    }

    /// Changed for Dirac: if a sync skipped a part of the room, reads what was
    /// deleted there from the homeserver, and applies it to the events held
    /// before ([`Self::apply_known_redactions`]). Nothing else tells of it
    /// until the room's own gap is filled whole: a thread's relations do not
    /// hold deletions, and a deleted reply would stay readable.
    ///
    /// Page by page to where the events held before end, with a pause after
    /// each as long as the homeserver took for it.
    ///
    /// Returns whether it read any. After an error, called again with the same
    /// `reached`, it goes on from what failed.
    #[cfg(feature = "e2e-encryption")]
    pub async fn read_skipped_deletions(
        &self,
        room_id: &RoomId,
        reached: &mut Option<DeletionsReached>,
    ) -> Result<bool> {
        const PAGE: u32 = 100;
        /// How far the clocks of two homeservers may be apart, in ms.
        const CLOCKS: u64 = 60 * 60 * 1000;
        /// How often a homeserver that fails is asked where the events held
        /// before end.
        const BOUNDARY_TRIES: u32 = 8;

        let client = self.inner.client()?;
        let Some(room) = client.get_room(room_id) else { return Ok(false) };
        let weak_room = WeakRoom::new(self.inner.client.clone(), room_id.to_owned());
        let pagination_error = |error| EventCacheError::PaginationError(Arc::new(error));
        let mut read = false;
        loop {
            let gap = thread_gaps::load(&weak_room).await?;
            let (Some(token), Some(held)) = (gap.token, gap.deletions_after) else {
                *reached = None;
                return Ok(read);
            };
            if reached.as_ref().is_none_or(|reached| reached.gap != token) {
                let step = DeletionsStep::Boundary { failures: 0 };
                *reached = Some(DeletionsReached { gap: token.clone(), step });
            }
            let Some(DeletionsReached { step, .. }) = reached else { continue };

            if let DeletionsStep::Boundary { failures } = step {
                // Without `true` it would give every member of the room as well.
                let context = room.event_with_context(&held.event_id, true, 0u32.into(), None);
                let until = match context.await {
                    Ok(context) => context.next_batch_token,
                    Err(error) => {
                        let status =
                            error.as_client_api_error().map(|error| error.status_code.as_u16());
                        let given_up = match status {
                            // Not reached, or refused for a while.
                            None | Some(429) => false,
                            Some(500..) => {
                                *failures += 1;
                                *failures >= BOUNDARY_TRIES
                            }
                            Some(_) => true,
                        };
                        if !given_up {
                            return Err(pagination_error(error));
                        }
                        debug!(event_id = %held.event_id, %error, "no context of a held event");
                        None
                    }
                };
                *step = DeletionsStep::Pages { until, from: token.clone(), passed: HashSet::new() };
            }

            while let DeletionsStep::Pages { until, from, passed } = step {
                let mut options = MessagesOptions::backward();
                options.from = Some(from.clone());
                options.to = until.clone();
                options.limit = PAGE.into();
                options.filter.types = Some(vec!["m.room.redaction".to_owned()]);
                let asked = Instant::now();
                let page = room.messages(options).await.map_err(pagination_error)?;
                let took = Instant::now().saturating_duration_since(asked);

                let rules = room.redaction_rules();
                let deleted: Vec<_> = page
                    .chunk
                    .iter()
                    .filter_map(|event| extract_redaction_target(event.raw(), &rules))
                    .collect();
                self.apply_known_redactions(room_id, &deleted).await?;
                read = true;

                // Only where the homeserver does not say where the events held
                // before end do the times tell: they are not the room's order.
                let before_held = until.is_none()
                    && !page.chunk.is_empty()
                    && page.chunk.iter().all(|event| {
                        event.timestamp().is_some_and(|ts| {
                            u64::from(ts.get()) + CLOCKS < u64::from(held.ts.get())
                        })
                    });
                // The same place again: there is nothing before it.
                let next = page
                    .end
                    .filter(|end| !before_held && end != from && Some(end) != until.as_ref());
                let Some(next) = next else {
                    *step = DeletionsStep::Read;
                    break;
                };
                passed.insert(std::mem::replace(from, next));
                if passed.contains(&*from) {
                    tracing::warn!(%room_id, "the homeserver's pages of deletions lead in a circle");
                    *step = DeletionsStep::Circle;
                    break;
                }
                sleep(took).await;
            }
            if matches!(step, DeletionsStep::Circle) {
                return Ok(read);
            }

            let (room_cache, _drop_handles) = self.room(room_id).await?;
            let _state = room_cache.state().write().await?;
            if thread_gaps::record_deletions_read(&weak_room, &token).await? {
                *reached = None;
                return Ok(read);
            }
        }
    }

    /// Takes in a thread's root as the homeserver gave it just now. Returns
    /// whether it told anything new of the thread.
    async fn take_fresh_root(
        &self,
        room_id: &RoomId,
        root_id: &EventId,
        root: &Event,
    ) -> Result<bool> {
        let Some(told) = root.thread_summary() else { return Ok(false) };
        match self.thread_info(room_id, root_id).await? {
            Some(known) => {
                if known.number_of_replies == told.num_replies
                    && known.latest_event == told.latest_reply
                {
                    return Ok(false);
                }
            }
            // A thread never heard of matters once its root is loaded; one
            // loaded later brings its summary.
            None => {
                if self.room(room_id).await?.0.find_event(root_id).await?.is_none() {
                    return Ok(false);
                }
            }
        }
        let (thread, _drop_handles) = self.thread(room_id, root_id).await?;
        thread.take_fresh_root(root).await?;
        Ok(true)
    }

    /// Changed for Dirac: applies deletions of these events of `room_id`
    /// learned elsewhere than the room's sync (a fetch, a push, a page of
    /// history read straight from the homeserver) to every cache of the
    /// room, in memory and in the store. Those of which no cache holds a copy
    /// are kept as deleted in the state store, so that no later write (an
    /// echo, a bundled event) brings their content back once the deletion
    /// journal forgot them. Call it for the targets of the deletion journal
    /// before they are acknowledged.
    #[cfg(feature = "e2e-encryption")]
    pub async fn apply_known_redactions(
        &self,
        room_id: &RoomId,
        event_ids: &[OwnedEventId],
    ) -> Result<()> {
        if event_ids.is_empty() {
            return Ok(());
        }
        let client = self.inner.client()?;
        match self.inner.all_caches_for_room(room_id).await {
            Ok(caches) => {
                // Before it is announced: whoever hears of it asks.
                {
                    let mut known = self.inner.known_deleted.lock().unwrap();
                    let known = known.entry(room_id.to_owned()).or_default();
                    if known.len() >= KNOWN_DELETED_KEPT {
                        known.clear();
                    }
                    known.extend(event_ids.iter().cloned());
                }
                caches.apply_known_redactions(&client, event_ids).await
            }
            // A room the client does not know has no cache; it may come back.
            Err(EventCacheError::RoomNotFound { .. }) => {
                persistence::record_deleted_without_copy(&client, room_id, event_ids).await
            }
            Err(error) => Err(error),
        }
    }

    /// Changed for Dirac: whether [`Self::apply_known_redactions`] named this
    /// event of the room in this run. The room may hold no redaction of it:
    /// whoever keeps a copy of an event that is not loaded asks here, once the
    /// room was told of.
    pub fn is_known_deleted(&self, room_id: &RoomId, event_id: &EventId) -> bool {
        let known = self.inner.known_deleted.lock().unwrap();
        known.get(room_id).is_some_and(|events| events.contains(event_id))
    }

    /// Forget all caches related to a single room.
    ///
    /// This will notify any live observers that the room has been cleared.
    ///
    /// Changed for Dirac: the media its events name leave the media store
    /// first ([`Self::forget_media_of_room`]).
    pub async fn forget_room(&self, room_id: &RoomId) -> Result<()> {
        self.inner.forget_room(room_id).await
    }

    /// Changed for Dirac: removes from the media store every media an event
    /// of `room_id` that the caches hold names, in the store or only in
    /// memory (an event-focused cache), as a deletion does
    /// ([`media::forget_media`]), and every media noted as fetched for
    /// anything in the room ([`crate::Media::note_media_owner`]), which
    /// covers events the caches no longer hold. The media store keeps media
    /// by URI alone, so a media another room's event names as well goes too;
    /// it is fetched again when shown.
    pub async fn forget_media_of_room(&self, room_id: &RoomId) -> Result<()> {
        self.inner.forget_media_of_room(room_id).await
    }

    /// Cleanly clear all the rooms' event caches.
    ///
    /// This will notify any live observers that the room has been cleared.
    pub async fn clear_all_rooms(&self) -> Result<()> {
        self.inner.clear_all_rooms().await
    }

    /// Subscribe to room _generic_ updates.
    ///
    /// If one wants to listen what has changed in a specific room for example,
    /// the [`RoomEventCache::subscribe`] is recommended. However, the
    /// [`Subscriber`] type triggers side-effects.
    ///
    /// If one wants to get a high-overview, generic, updates for rooms, and
    /// without side-effects, this method is recommended. Also, dropping the
    /// receiver of this channel will not trigger any side-effect.
    ///
    /// Changed for Dirac: loading a room that has events sends an update the
    /// first time only, not when the room had to make place for others and is
    /// loaded again.
    pub fn subscribe_to_room_generic_updates(&self) -> Receiver<RoomEventCacheGenericUpdate> {
        self.inner.generic_update_sender.subscribe()
    }

    /// Changed for Dirac: subscribe to the events that syncs left out
    /// (`limited` timelines) and that came in later, as the gaps were filled.
    ///
    /// Event handlers hear only what a sync brings, so never these. A gap
    /// counts once the cache has events from before it: the events before the
    /// oldest one known are the room's history, not something a sync left out,
    /// and are not told of.
    pub fn subscribe_to_filled_gaps(&self) -> Receiver<RoomEventCacheGapFilled> {
        self.inner.linked_chunk_update_sender.subscribe_to_filled_gaps()
    }

    /// Returns the shared [`BackPaginationQueue`], if enabled at construction
    /// with [`ClientBuilder::with_enable_automatic_back_pagination`].
    ///
    /// [`ClientBuilder::with_enable_automatic_back_pagination`]: crate::ClientBuilder::with_enable_automatic_back_pagination
    pub fn back_pagination_queue(&self) -> Option<BackPaginationQueue> {
        self.inner.back_pagination_queue.get().cloned()
    }
}

/// Global configuration for the [`EventCache`], applied to every single room.
#[derive(Clone, Copy, Debug)]
pub struct EventCacheConfig {
    /// Maximum number of concurrent /event requests when loading pinned events.
    pub max_pinned_events_concurrent_requests: usize,

    /// Maximum number of pinned events to load, for any room.
    pub max_pinned_events_to_load: usize,

    /// The maximum number of back-paginations the background queue runs at
    /// once, across all rooms and use cases. Bounds server load.
    ///
    /// Defaults to
    /// [`EventCacheConfig::DEFAULT_MAX_CONCURRENT_BACK_PAGINATIONS`].
    pub max_concurrent_back_paginations: NonZeroUsize,
}

impl EventCacheConfig {
    /// The default maximum number of pinned events to load.
    pub const DEFAULT_MAX_EVENTS_TO_LOAD: usize = 128;

    /// The default maximum number of concurrent requests to perform when
    /// loading the pinned events.
    pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 8;

    /// The default maximum number of concurrent background back-paginations
    /// (see also [`EventCacheConfig::max_concurrent_back_paginations`]).
    pub const DEFAULT_MAX_CONCURRENT_BACK_PAGINATIONS: NonZeroUsize = NonZeroUsize::new(3).unwrap();
}

impl Default for EventCacheConfig {
    fn default() -> Self {
        Self {
            max_pinned_events_concurrent_requests: Self::DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_pinned_events_to_load: Self::DEFAULT_MAX_EVENTS_TO_LOAD,
            max_concurrent_back_paginations: Self::DEFAULT_MAX_CONCURRENT_BACK_PAGINATIONS,
        }
    }
}

/// Changed for Dirac: maximum number of cold (unsubscribed, unheld) rooms
/// retained in [`EventCacheInner::by_room`] on native targets. Web keeps rooms
/// loaded so IndexedDB cold opens stay unaffected.
#[cfg(target_os = "android")]
const DEFAULT_MAX_CACHED_ROOMS: usize = 16;
#[cfg(all(not(target_family = "wasm"), not(target_os = "android")))]
const DEFAULT_MAX_CACHED_ROOMS: usize = 32;

/// Changed for Dirac: how many deleted events of a room
/// [`EventCache::is_known_deleted`] remembers.
const KNOWN_DELETED_KEPT: usize = 10_000;

type CachesByRoom = HashMap<OwnedRoomId, Caches>;

struct EventCacheInner {
    /// A weak reference to the inner client, useful when trying to get a handle
    /// on the owning client.
    client: WeakClient,

    /// Global configuration for the event cache.
    config: StdRwLock<EventCacheConfig>,

    /// Lock around the state of the Event Cache, containing all the cache
    /// states.
    state: StateLock,

    /// Lazily-filled cache of live [`RoomEventCache`], once per room.
    //
    // It's behind an `Arc` to get owned locks.
    by_room: Arc<RwLock<CachesByRoom>>,

    /// Changed for Dirac: the rooms that are in [`Self::by_room`], or were and
    /// had to make place: loading one of them again is no news of it.
    loaded_rooms: StdMutex<HashSet<OwnedRoomId>>,

    /// Changed for Dirac: see [`EventCache::is_known_deleted`]. At most about
    /// [`KNOWN_DELETED_KEPT`] of a room; past that it starts over, when whoever
    /// was told of the earlier ones has long asked.
    known_deleted: StdMutex<HashMap<OwnedRoomId, HashSet<OwnedEventId>>>,

    /// Changed for Dirac: LRU access order of rooms in [`Self::by_room`] on
    /// native targets (front = least recently used, back = most recently used).
    #[cfg(not(target_family = "wasm"))]
    room_lru: StdMutex<VecDeque<OwnedRoomId>>,

    /// Changed for Dirac: soft cap on rooms held in [`Self::by_room`] on
    /// native targets; active/subscribed/held rooms are never evicted.
    #[cfg(not(target_family = "wasm"))]
    max_cached_rooms: AtomicUsize,

    /// A sender for notifications that a room _may_ need to be auto-shrunk.
    ///
    /// Needs to live here, so it may be passed to each [`RoomEventCache`]
    /// instance.
    ///
    /// See doc comment of [`tasks::auto_shrink_linked_chunk_task`].
    auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,

    /// A sender for room generic update.
    ///
    /// See doc comment of [`RoomEventCacheGenericUpdate`] and
    /// [`EventCache::subscribe_to_room_generic_updates`].
    generic_update_sender: Sender<RoomEventCacheGenericUpdate>,

    /// A sender for a persisted linked chunk update.
    ///
    /// This is used to notify that some linked chunk has persisted some updates
    /// to a store, during sync or a back-pagination of _any_ linked chunk. This
    /// can be used by observers to look for new events.
    ///
    /// See doc comment of [`RoomEventCacheLinkedChunkUpdate`].
    linked_chunk_update_sender: LinkedChunkUpdateSender,

    /// A test helper receiver that will be emitted every time the thread
    /// subscriber task subscribed to a new thread.
    ///
    /// This is helpful for tests to coordinate that a new thread subscription
    /// has been sent or not.
    thread_subscriber_sender: Sender<()>,

    #[cfg(feature = "e2e-encryption")]
    redecryption_channels: redecryptor::RedecryptorChannels,

    /// Whether to spawn the [`BackPaginationQueue`] at subscription time; set
    /// once, at construction, via
    /// [`ClientBuilder::with_enable_automatic_back_pagination`].
    ///
    /// [`ClientBuilder::with_enable_automatic_back_pagination`]: crate::ClientBuilder::with_enable_automatic_back_pagination
    enable_automatic_back_pagination: bool,

    /// State for the automatic pagination mechanism.
    ///
    /// Deferred initialization: spawned at subscription time, if
    /// `enable_automatic_back_pagination` is set.
    back_pagination_queue: OnceLock<BackPaginationQueue>,
}

impl EventCacheInner {
    fn client(&self) -> Result<Client> {
        self.client.get().ok_or(EventCacheError::ClientDropped)
    }

    /// Changed for Dirac: see [`EventCache::forget_media_of_room`].
    async fn forget_media_of_room(&self, room_id: &RoomId) -> Result<()> {
        let client = self.client()?;
        let mut uris = std::collections::BTreeSet::new();
        {
            let store = client.event_cache_store().lock().await?;
            if let Some(store) = store.as_clean() {
                for event in store.get_room_events(room_id, None, None).await? {
                    uris.extend(media::media_uris(event.raw()));
                }
            }
        }
        if let Some(caches) = self.by_room.read().await.get(room_id) {
            for cache in caches.event_focused.read().await.values() {
                for event in cache.events().await? {
                    uris.extend(media::media_uris(event.raw()));
                }
            }
        }
        media::forget_media(&client, uris).await;
        if let Err(error) = client.media().forget_media_of_room(room_id).await {
            tracing::warn!(%error, "could not remove the media fetched for a room");
        }
        Ok(())
    }

    /// Clear a single room's data.
    async fn forget_room(&self, room_id: &RoomId) -> Result<()> {
        // The constraints are very similar to what we do in `clear_all_rooms`.
        // See this information to understand them.

        // Changed for Dirac: read while the events are still there. The room
        // is forgotten all the same; the media store's own retention removes
        // what stays.
        if let Err(error) = self.forget_media_of_room(room_id).await {
            tracing::warn!(%room_id, %error, "could not remove the media of a forgotten room");
        }

        let mut caches_for_all_rooms = self.by_room.write().await;

        // Clear the room's stored events and remove its underlying state
        self.state.clear_and_remove(&caches_for_all_rooms, room_id).await?;

        // Finally, we forget the corresponding caches.
        caches_for_all_rooms.remove(room_id);
        self.loaded_rooms.lock().unwrap().remove(room_id);
        self.known_deleted.lock().unwrap().remove(room_id);
        #[cfg(not(target_family = "wasm"))]
        self.remove_from_room_lru(room_id);

        Ok(())
    }

    /// Changed for Dirac: applies a change of the ignored users from `before`
    /// to `now`. A room that is held (shown, see [`RoomEventCache::hold`])
    /// keeps its events: those of the newly ignored users go, in place (from
    /// its threads, event-focused timelines and pinned list too), and if
    /// some users are no longer ignored, its events are forgotten once it is no
    /// longer held, so that theirs come again. Every other room is cleared, as
    /// [`Self::clear_all_rooms`] clears them all when none is held.
    async fn apply_ignore_list_change(
        &self,
        before: &[OwnedUserId],
        now: &[OwnedUserId],
    ) -> Result<()> {
        // Every loaded pinned list loads again, in place, once the rest is
        // done: its rows of the newly ignored go, those of users no longer
        // ignored come back. A cleared room's list is filled again too.
        let pinned: Vec<_> = {
            let by_room = self.by_room.read().await;
            by_room.values().filter_map(|caches| caches.pinned_events.get().cloned()).collect()
        };
        self.apply_ignore_list_change_to_timelines(before, now).await?;
        for list in pinned {
            if let Err(error) = list.refresh().await {
                tracing::warn!(room_id = %list.room_id(), %error, "could not load the pinned events again");
            }
        }
        Ok(())
    }

    /// Changed for Dirac: see [`Self::apply_ignore_list_change`].
    async fn apply_ignore_list_change_to_timelines(
        &self,
        before: &[OwnedUserId],
        now: &[OwnedUserId],
    ) -> Result<()> {
        let newly: Vec<OwnedUserId> =
            now.iter().filter(|user| !before.contains(user)).cloned().collect();
        let unignored = before.iter().any(|user| !now.contains(user));

        let held = {
            let by_room = self.by_room.read().await;
            let mut held = Vec::new();
            for caches in by_room.values() {
                // Invalidate even unpublished contexts. Prune existing views
                // in place, including rooms without a live timeline hold.
                caches.room.state().write().await?.focus_generation.advance();
                for timeline in caches.event_focused.read().await.values() {
                    timeline.forget_senders(&newly).await?;
                }
                if caches.room.is_held().await? {
                    let threads: Vec<_> = caches.threads.read().await.values().cloned().collect();
                    held.push((caches.room.clone(), threads));
                }
            }
            held
        };
        if held.is_empty() {
            return self.clear_all_rooms().await;
        }

        // Users no longer ignored need nothing until the room is cleared: their
        // events were never received.
        let _ = unignored;
        for (room, threads) in &held {
            room.forget_senders(&newly).await?;
            for thread in threads {
                thread.forget_senders(&newly).await?;
            }
        }
        let held: Vec<_> = held.into_iter().map(|(room, ..)| room).collect();

        let Some(client) = self.client.get() else {
            return Ok(());
        };
        let held: HashSet<OwnedRoomId> =
            held.iter().map(|room| room.room_id().to_owned()).collect();
        let caches_for_all_rooms = self.by_room.write().await;
        for room in client.rooms() {
            if !held.contains(room.room_id()) {
                self.state.clear_and_reload(&caches_for_all_rooms, Some(room.room_id())).await?;
            }
        }

        Ok(())
    }

    /// Clears all the rooms' data.
    async fn clear_all_rooms(&self) -> Result<()> {
        // Okay, here's where things get delicate.
        //
        // On the one hand, `by_room` may include storage for _some_ caches that
        // we know about, but not _all_ of them. Any cache that hasn't been
        // loaded in the client, or touched by a sync, will remain unloaded in
        // memory, so it will be missing from `self.by_room`. As a result, we
        // need to make sure that we're hitting the storage backend to _really_
        // clear all the caches, including those that haven't been loaded yet.
        //
        // On the other hand, one must NOT clear the `by_room` map, because if
        // someone subscribed to a cache update, they would never get any new
        // update for that cache, since re-creating the cache would create a
        // new, unrelated sender.
        //
        // So we need to _keep_ the caches in `by_room` alive, while clearing
        // them in the store backend.
        //
        // As a result, for a short while, the in-memory linked chunks will be
        // desynchronised from the storage. We need to be careful then. During
        // that short while, we don't want _anyone_ to touch the linked chunks
        // (be it in memory or in the storage).
        //
        // And since that requirement applies to _any_ cache in `by_room` at the
        // same time, we'll have to take the lock for _all_ the live caches and
        // for the states, so as to properly clear the underlying storage.

        // We acquire an exclusive access to `by_room`.
        let caches_for_all_rooms = self.by_room.write().await;

        // Then, we can clear and reload the states for all the rooms.
        self.state.clear_and_reload(&caches_for_all_rooms, None).await?;

        Ok(())
    }

    /// Handles a single set of room updates at once.
    #[instrument(skip(self, updates))]
    async fn handle_room_updates(&self, updates: RoomUpdates) -> Result<()> {
        // Changed for Dirac: the store's cross-process lock is taken once for
        // all the rooms of the response. Each room's state takes it again,
        // which costs nothing while it is held; otherwise each room took and
        // gave back the lease in the store, and a first sync of a hundred
        // rooms spent much of its time there. A lock found dirty (another
        // process had it) is not held, so that each room's state finds it
        // dirty and reloads itself, as before.
        let _held = match self.client.get() {
            Some(client) => match client.event_cache_store().lock().await {
                Ok(MappedCrossProcessLockState::Clean(guard)) => Some(guard),
                Ok(MappedCrossProcessLockState::Dirty(_)) | Err(_) => None,
            },
            None => None,
        };

        // NOTE: We tried to make this concurrent at some point, but it turned
        // out to be a performance regression, even for large sync updates.
        // Lacking time to investigate, this code remains sequential for now.
        // See also https://github.com/matrix-org/matrix-rust-sdk/pull/5426.

        // Left rooms.
        for (room_id, left_room_update) in updates.left {
            trace!(?room_id, "Handling a `LeftRoomUpdate`");

            self.all_caches_for_room(&room_id)
                .await?
                .handle_left_room_update(left_room_update)
                .await?;

            // Changed for Dirac: the account left the room, by its own act,
            // another device's, a kick or a ban: the media of the room's
            // events leave the media store.
            if let Err(error) = self.forget_media_of_room(&room_id).await {
                tracing::warn!(%room_id, %error, "could not remove the media of a room left");
            }
        }

        // Changed for Dirac: the timeline of a room kept as invited or
        // knocking while the homeserver is asked about the account's
        // membership.
        for (room_id, timeline) in updates.held_timelines {
            trace!(?room_id, "Handling the timeline of a room in doubt");

            self.all_caches_for_room(&room_id)
                .await?
                .handle_left_room_update(matrix_sdk_base::sync::LeftRoomUpdate {
                    timeline,
                    ..Default::default()
                })
                .await?;
        }

        // Joined rooms.
        for (room_id, joined_room_update) in updates.joined {
            trace!(?room_id, "Handling a `JoinedRoomUpdate`");

            self.all_caches_for_room(&room_id)
                .await?
                .handle_joined_room_update(joined_room_update)
                .await?;
        }

        // Invited rooms.
        //
        // We don't handle `updates.invite` because they contain stripped-state
        // events, which is not handled by the Event Cache for the moment.

        Ok(())
    }

    /// Changed for Dirac: record `room_id` as most recently used.
    #[cfg(not(target_family = "wasm"))]
    fn touch_room(&self, room_id: &RoomId) {
        let mut lru = self.room_lru.lock().unwrap();
        if lru.back().is_some_and(|id| id == room_id) {
            return;
        }
        lru.retain(|id| id != room_id);
        lru.push_back(room_id.to_owned());
    }

    /// Changed for Dirac: remove `room_id` from the room LRU list.
    #[cfg(not(target_family = "wasm"))]
    fn remove_from_room_lru(&self, room_id: &RoomId) {
        self.room_lru.lock().unwrap().retain(|id| id != room_id);
    }

    /// Changed for Dirac: evict cold idle rooms beyond `max_cached_rooms`.
    #[cfg(not(target_family = "wasm"))]
    pub(super) async fn evict_cold_rooms(&self) {
        let cap = self.max_cached_rooms.load(Ordering::Relaxed);
        if self.by_room.read().await.len() <= cap {
            return;
        }
        let mut by_room = self.by_room.write().await;
        self.evict_cold_rooms_locked(&mut by_room, None).await;
    }

    /// Changed for Dirac: evict cold idle rooms beyond `max_cached_rooms`
    /// while already holding the exclusive `by_room` write lock.
    #[cfg(not(target_family = "wasm"))]
    async fn evict_cold_rooms_locked(
        &self,
        by_room: &mut CachesByRoom,
        keep_room_id: Option<&RoomId>,
    ) {
        let cap = self.max_cached_rooms.load(Ordering::Relaxed);
        let excess = by_room.len().saturating_sub(cap);
        if excess == 0 {
            return;
        }
        let candidates: Vec<OwnedRoomId> = {
            let lru = self.room_lru.lock().unwrap();
            let mut ordered: Vec<OwnedRoomId> = lru
                .iter()
                .filter(|id| {
                    keep_room_id.is_none_or(|keep| id.as_str() != keep.as_str())
                        && by_room.get(*id).is_some_and(Caches::is_eviction_candidate)
                })
                .cloned()
                .collect();
            for (id, caches) in by_room.iter() {
                if keep_room_id.is_none_or(|keep| id.as_str() != keep.as_str())
                    && caches.is_eviction_candidate()
                    && !ordered.contains(id)
                {
                    ordered.push(id.clone());
                }
            }
            ordered
        };
        if candidates.is_empty() {
            return;
        }
        let evicted = self.state.evict_idle_rooms(by_room, &candidates, excess).await;
        if !evicted.is_empty() {
            let mut lru = self.room_lru.lock().unwrap();
            for room_id in evicted {
                by_room.remove(&room_id);
                lru.retain(|id| id != &room_id);
            }
        }
    }

    /// Return all the event caches associated to a specific room.
    async fn all_caches_for_room(
        &self,
        room_id: &RoomId,
    ) -> Result<OwnedRwLockReadGuard<CachesByRoom, Caches>> {
        // Fast path: the entry exists; let's acquire a read lock, it's cheaper
        // than a write lock.
        match OwnedRwLockReadGuard::try_map(self.by_room.clone().read_owned().await, |by_room| {
            by_room.get(room_id)
        }) {
            Ok(caches) => {
                #[cfg(not(target_family = "wasm"))]
                self.touch_room(room_id);
                Ok(caches)
            }

            Err(by_room_guard) => {
                // Slow-path: the entry doesn't exist; let's acquire a write
                // lock.
                drop(by_room_guard);
                let by_room_guard = self.by_room.clone().write_owned().await;

                // In the meanwhile, some other caller might have obtained write
                // access and done the same, so check for existence again.
                let mut by_room_guard =
                    match OwnedRwLockWriteGuard::try_downgrade_map(by_room_guard, |by_room| {
                        by_room.get(room_id)
                    }) {
                        Ok(caches) => {
                            #[cfg(not(target_family = "wasm"))]
                            self.touch_room(room_id);
                            return Ok(caches);
                        }
                        Err(by_room_guard) => by_room_guard,
                    };

                let loaded_before = self.loaded_rooms.lock().unwrap().contains(room_id);
                let caches = Caches::new(
                    &self.client,
                    room_id,
                    self.generic_update_sender.clone(),
                    self.linked_chunk_update_sender.clone(),
                    self.auto_shrink_sender.clone(),
                    &self.state,
                    self.back_pagination_queue.get().cloned(),
                    loaded_before,
                )
                .await?;

                by_room_guard.insert(room_id.to_owned(), caches);
                if !loaded_before {
                    self.loaded_rooms.lock().unwrap().insert(room_id.to_owned());
                }
                #[cfg(not(target_family = "wasm"))]
                {
                    self.touch_room(room_id);
                    self.evict_cold_rooms_locked(&mut by_room_guard, Some(room_id)).await;
                }

                Ok(OwnedRwLockWriteGuard::try_downgrade_map(by_room_guard, |by_room| {
                    by_room.get(room_id)
                })
                .expect("`Caches` has just been inserted"))
            }
        }
    }
}

/// Indicate where events are coming from.
#[derive(Debug, Clone)]
pub enum EventsOrigin {
    /// Events are coming from a sync.
    Sync,

    /// Events are coming from pagination.
    Pagination,

    /// The cause of the change is purely internal to the cache.
    Cache,
}

#[cfg(test)]
mod tests {
    use std::{ops::Not, sync::Arc, time::Duration};

    use assert_matches::assert_matches;
    use futures_util::FutureExt as _;
    use matrix_sdk_base::{
        RoomState,
        cross_process_lock::CrossProcessLockConfig,
        event_cache::store::{EventCacheStore, MemoryStore},
        linked_chunk::{ChunkIdentifier, LinkedChunkId, Position, Update},
        store::StoreConfig,
        sync::{JoinedRoomUpdate, RoomUpdates, Timeline},
    };
    use matrix_sdk_test::{
        JoinedRoomBuilder, SyncResponseBuilder, TestRoom, User, async_test,
        event_factory::EventFactory,
    };
    use ruma::{event_id, room_id, user_id};
    use tokio::time::sleep;

    #[cfg(feature = "e2e-encryption")]
    use super::{
        DeletionsReached, DeletionsStep,
        thread_gaps::{self, Held},
    };
    use super::{EventCacheError, RoomEventCacheGenericUpdate};
    use crate::test_utils::{
        assert_event_matches_msg, client::MockClientBuilder, logged_in_client,
    };

    /// Deletions that were all read, but could not be recorded as read, are
    /// recorded without another request.
    #[cfg(all(feature = "e2e-encryption", not(target_family = "wasm")))]
    #[async_test]
    async fn test_deletions_read_are_recorded_without_reading_them_again() {
        use crate::{room::WeakRoom, test_utils::mocks::MatrixMockServer};

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let cache = client.event_cache().expect("an event cache");
        let room = server.sync_joined_room(&client, room_id!("!hall:example.org")).await;
        let weak = WeakRoom::new(cache.inner.client.clone(), room.room_id().to_owned());
        let held = Held {
            event_id: event_id!("$held").to_owned(),
            ts: ruma::MilliSecondsSinceUnixEpoch(1u32.into()),
        };
        thread_gaps::record(&weak, "gap", Some(held)).await.unwrap();

        // Any request fails here.
        let mut reached =
            Some(DeletionsReached { gap: "gap".to_owned(), step: DeletionsStep::Read });
        assert!(!cache.read_skipped_deletions(room.room_id(), &mut reached).await.unwrap());
        assert!(reached.is_none());
        assert!(thread_gaps::load(&weak).await.unwrap().deletions_after.is_none());
    }

    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_logout_shuts_down_the_event_cache() {
        use std::ops::ControlFlow;

        use matrix_sdk_common::timeout::timeout;

        use super::back_pagination_queue::{
            BackPaginationLimit, BackPaginationQueueError, BackPaginationRequest, Priority,
        };
        use crate::test_utils::mocks::MatrixMockServer;

        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| builder.with_enable_automatic_back_pagination(true))
            .build()
            .await;

        server.mock_logout().ok().mock_once().mount().await;

        let event_cache = client.event_cache().unwrap();
        let back_pagination_queue = event_cache
            .back_pagination_queue()
            .expect("the back-pagination queue should be enabled");
        let drop_handles = event_cache.drop_handles.clone();

        assert!(drop_handles.ignore_user_list_update_task.is_finished().not());

        client.logout().await.unwrap();

        // All the background tasks are aborted…
        timeout(
            async {
                while !(drop_handles.ignore_user_list_update_task.is_finished()
                    && drop_handles.auto_shrink_linked_chunk_task.is_finished()
                    && drop_handles.thread_subscriber_task.is_finished())
                {
                    sleep(Duration::from_millis(10)).await;
                }
            },
            Duration::from_secs(5),
        )
        .await
        .expect("the event cache tasks should be aborted after a logout");

        #[cfg(feature = "experimental-search")]
        assert!(drop_handles.search_indexing_task.is_finished());

        // … and the back-pagination queue doesn't accept new requests anymore.
        timeout(
            async {
                loop {
                    let request = BackPaginationRequest {
                        room_id: TestRoom::Default.into(),
                        priority: Priority::Normal,
                        stop: Box::new(|_| ControlFlow::Continue(())),
                        batch_size: 10,
                        limit: BackPaginationLimit::Unbounded,
                    };

                    if let Err(BackPaginationQueueError::ShutDown) =
                        back_pagination_queue.enqueue(request)
                    {
                        break;
                    }

                    sleep(Duration::from_millis(10)).await;
                }
            },
            Duration::from_secs(5),
        )
        .await
        .expect("the back-pagination queue should be shut down after a logout");
    }

    #[async_test]
    async fn test_get_event_by_id() {
        let client = MockClientBuilder::new(None).build().await;
        let room_id1 = TestRoom::Default;
        let room_id2 = TestRoom::Other;

        client.base_client().get_or_create_room(room_id1.into(), RoomState::Joined);
        client.base_client().get_or_create_room(room_id2.into(), RoomState::Joined);

        let event_cache = client.event_cache().unwrap();

        // Insert two rooms with a few events.
        let f = EventFactory::new().room(room_id1).sender(User::Alice);

        let eid1 = event_id!("$1");
        let eid2 = event_id!("$2");
        let eid3 = event_id!("$3");

        let joined_room_update1 = JoinedRoomUpdate {
            timeline: Timeline {
                events: vec![
                    f.text_msg("hey").event_id(eid1).into(),
                    f.text_msg("you").event_id(eid2).into(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };

        let joined_room_update2 = JoinedRoomUpdate {
            timeline: Timeline {
                events: vec![f.text_msg("bjr").event_id(eid3).into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let mut updates = RoomUpdates::default();
        updates.joined.insert(room_id1.into(), joined_room_update1);
        updates.joined.insert(room_id2.into(), joined_room_update2);

        // Have the event cache handle them.
        event_cache.inner.handle_room_updates(updates).await.unwrap();

        // We can find the events in a single room.
        let (room_event_cache, _drop_handles) = event_cache.room(room_id1.into()).await.unwrap();

        let found1 = room_event_cache.find_event(eid1).await.unwrap().unwrap();
        assert_event_matches_msg(&found1, "hey");

        let found2 = room_event_cache.find_event(eid2).await.unwrap().unwrap();
        assert_event_matches_msg(&found2, "you");

        // Retrieving the event with id3 from the room which doesn't contain it
        // will fail…
        assert!(room_event_cache.find_event(eid3).await.unwrap().is_none());
    }

    #[async_test]
    async fn test_generic_update_when_loading_rooms() {
        // Create 2 rooms. One of them has data in the event cache storage.
        let user = User::Alice;

        let room_id_0 = TestRoom::Default;
        let room_id_1 = TestRoom::Other;

        let event_factory = EventFactory::new().room(room_id_0).sender(user);

        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id_0.into()),
                vec![
                    // Non-empty items chunk.
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![
                            event_factory
                                .text_msg("hello")
                                .event_id(event_id!("$ev0"))
                                .into_event(),
                        ],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "foo".to_owned(),
                    })
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id_0.into(), RoomState::Joined);
        client.base_client().get_or_create_room(room_id_1.into(), RoomState::Joined);

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // Room 0 has initial data, so it must trigger a generic update.
        {
            let _room_event_cache = event_cache.room(room_id_0.into()).await.unwrap();

            assert_matches!(
                generic_stream.recv().await,
                Ok(RoomEventCacheGenericUpdate { room_id }) => {
                    assert_eq!(room_id, room_id_0);
                }
            );
        }

        // Room 1 has NO initial data, so nothing should happen.
        {
            let _room_event_cache = event_cache.room(room_id_1.into()).await.unwrap();

            assert!(generic_stream.recv().now_or_never().is_none());
        }
    }

    #[async_test]
    async fn test_generic_update_when_paginating_room() {
        // Create 1 room, with 4 chunks in the event cache storage.
        let user = User::Alice;
        let room_id = TestRoom::Default;

        let event_factory = EventFactory::new().room(room_id).sender(user);

        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    // Empty chunk.
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    // Empty chunk.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    // Non-empty items chunk.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(1)),
                        new: ChunkIdentifier::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(2), 0),
                        items: vec![
                            event_factory
                                .text_msg("hello")
                                .event_id(event_id!("$ev0"))
                                .into_event(),
                        ],
                    },
                    // Non-empty items chunk.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(2)),
                        new: ChunkIdentifier::new(3),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(3), 0),
                        items: vec![
                            event_factory
                                .text_msg("world")
                                .event_id(event_id!("$ev1"))
                                .into_event(),
                        ],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "foo".to_owned(),
                    })
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // Room is initialised, it gets one event in the timeline.
        let (room_event_cache, _) = event_cache.room(room_id.into()).await.unwrap();

        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(room_id, expected_room_id);
            }
        );

        let pagination = room_event_cache.pagination();

        // Paginate, it gets one new event in the timeline.
        let pagination_outcome = pagination.run_backwards_once(1).await.unwrap();

        assert_eq!(pagination_outcome.events.len(), 1);
        assert!(pagination_outcome.reached_start.not());
        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(room_id, expected_room_id);
            }
        );

        // Paginate, it goes through the empty chunks, gets zero new event in
        // the timeline, and reaches the start.
        let pagination_outcome = pagination.run_backwards_once(1).await.unwrap();

        assert!(pagination_outcome.events.is_empty());
        assert!(pagination_outcome.reached_start);
        assert!(generic_stream.recv().now_or_never().is_none());
    }

    #[async_test]
    async fn test_for_room_when_room_is_not_found() {
        let client = MockClientBuilder::new(None).build().await;
        let room_id = TestRoom::Default;

        let event_cache = client.event_cache().unwrap();

        // Room doesn't exist. It returns an error.
        assert_matches!(
            event_cache.room(room_id.into()).await,
            Err(EventCacheError::RoomNotFound { room_id: not_found_room_id }) => {
                assert_eq!(room_id, not_found_room_id);
            }
        );

        // Now create the room.
        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        // Room exists. Everything fine.
        assert!(event_cache.room(room_id.into()).await.is_ok());
    }

    /// Test that the event cache does not create reference cycles or tasks that
    /// retain its reference indefinitely, preventing it from being deallocated.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_no_refcycle_event_cache_tasks() {
        let client = MockClientBuilder::new(None).build().await;

        // Wait for the init tasks to die.
        sleep(Duration::from_secs(1)).await;

        let event_cache_weak = Arc::downgrade(&client.event_cache().unwrap().inner);
        assert_eq!(event_cache_weak.strong_count(), 2);

        {
            let room_id = TestRoom::Default;

            // Have the client know the room.
            let response = SyncResponseBuilder::default()
                .add_joined_room(JoinedRoomBuilder::new(room_id))
                .build_sync_response();
            client.inner.base_client.receive_sync_response(response).await.unwrap();

            let (_room_event_cache, _drop_handles) =
                client.event_cache().unwrap().room(room_id.into()).await.unwrap();
        }

        drop(client);

        // Give a bit of time for background tasks to die.
        sleep(Duration::from_secs(1)).await;

        // No strong counts should exist now that the Client has been dropped.
        assert_eq!(
            event_cache_weak.strong_count(),
            0,
            "Too many strong references to the event cache {}",
            event_cache_weak.strong_count()
        );
    }

    /// Dropping the future creating a room's caches must not leave the room
    /// state half-created, which would make every later attempt fail.
    #[async_test]
    async fn test_cancelled_caches_creation_can_be_retried() {
        let client = MockClientBuilder::new(None).build().await;
        let room_id_a = TestRoom::Default;
        let room_id_b = TestRoom::Other;

        client.base_client().get_or_create_room(room_id_a.into(), RoomState::Joined);
        client.base_client().get_or_create_room(room_id_b.into(), RoomState::Joined);

        let event_cache = client.event_cache().unwrap();

        let (room_a, _drop_handles) = event_cache.room(room_id_a.into()).await.unwrap();

        // Hold the state write lock so that creating room B's caches waits on
        // it.
        let guard = room_a.state().write().await.unwrap();

        let mut create_b = Box::pin(event_cache.room(room_id_b.into()));
        assert!(create_b.as_mut().now_or_never().is_none());

        // Queue another writer behind room B's creation.
        let mut other_writer = Box::pin(room_a.state().write());
        assert!(other_writer.as_mut().now_or_never().is_none());

        // Room B's creation gets the lock and inserts its state. If anything
        // still has to wait after that (behind the other writer), cancel it
        // there.
        drop(guard);
        let _ = create_b.as_mut().now_or_never();
        drop(create_b);
        drop(other_writer);

        // Creating room B's caches again works.
        event_cache.room(room_id_b.into()).await.unwrap();
    }

    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_by_room_lru_eviction_and_reload() {
        let client = logged_in_client(None).await;
        let r1 = room_id!("!r1:saucisse.bzh");
        let r2 = room_id!("!r2:saucisse.bzh");
        let r3 = room_id!("!r3:saucisse.bzh");
        for r in [r1, r2, r3] {
            client.base_client().get_or_create_room(r, RoomState::Joined);
        }

        let event_cache = client.event_cache().unwrap();
        event_cache.inner.max_cached_rooms.store(2, std::sync::atomic::Ordering::Relaxed);

        let sender = user_id!("@alice:saucisse.bzh");
        let push_msg = |r: &ruma::RoomId, id: &ruma::EventId, body: &str| {
            let f = EventFactory::new().room(r).sender(sender);
            let mut updates = RoomUpdates::default();
            updates.joined.insert(
                r.to_owned(),
                JoinedRoomUpdate {
                    timeline: Timeline {
                        events: vec![f.text_msg(body).event_id(id).into()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
            updates
        };

        event_cache
            .inner
            .handle_room_updates(push_msg(r1, event_id!("$1"), "first"))
            .await
            .unwrap();
        event_cache
            .inner
            .handle_room_updates(push_msg(r2, event_id!("$2"), "second"))
            .await
            .unwrap();
        event_cache
            .inner
            .handle_room_updates(push_msg(r3, event_id!("$3"), "third"))
            .await
            .unwrap();

        {
            let by_room = event_cache.inner.by_room.read().await;
            assert_eq!(by_room.len(), 2);
            assert!(!by_room.contains_key(r1), "oldest idle room r1 should be evicted");
            assert!(by_room.contains_key(r2));
            assert!(by_room.contains_key(r3));
        }

        // Reload r1: its stored event is still present and r2 becomes the evicted LRU room.
        {
            let (room1, _drop_handles) = event_cache.room(r1).await.unwrap();
            let ev =
                room1.find_event(event_id!("$1")).await.unwrap().expect("r1 reloaded from store");
            assert_event_matches_msg(&ev, "first");
        }
        {
            let by_room = event_cache.inner.by_room.read().await;
            assert_eq!(by_room.len(), 2);
            assert!(by_room.contains_key(r1));
            assert!(!by_room.contains_key(r2));
            assert!(by_room.contains_key(r3));
        }

        // Syncing a duplicate of `$1` alongside a new `$4` into r1 deduplicates cleanly.
        let f1 = EventFactory::new().room(r1).sender(sender);
        let mut dup_and_new = RoomUpdates::default();
        dup_and_new.joined.insert(
            r1.to_owned(),
            JoinedRoomUpdate {
                timeline: Timeline {
                    events: vec![
                        f1.text_msg("first").event_id(event_id!("$1")).into(),
                        f1.text_msg("fourth").event_id(event_id!("$4")).into(),
                    ],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        event_cache.inner.handle_room_updates(dup_and_new).await.unwrap();

        let (room1, _drop_handles) = event_cache.room(r1).await.unwrap();
        let events = room1.events().await.unwrap();
        let ids: Vec<_> = events.iter().filter_map(|e| e.event_id()).collect();
        assert_eq!(ids, vec![event_id!("$1"), event_id!("$4")]);
    }

    /// The latest event of a room follows also after more updates than its
    /// listener can fall behind.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_the_latest_event_follows_after_missed_updates() {
        let room_id = room_id!("!r1:example.org");
        let client = logged_in_client(None).await;
        client.base_client().get_or_create_room(room_id, RoomState::Joined);
        let event_cache = client.event_cache().unwrap();
        let latest_events = client.latest_events().await.unwrap();
        let mut values =
            latest_events.listen_and_subscribe_to_room(room_id).await.unwrap().unwrap();

        // More updates than there is room for, with no pause between them.
        let flood = || {
            for _ in 0..200 {
                let room_id = room_id!("!r2:example.org").to_owned();
                let _ = event_cache
                    .inner
                    .generic_update_sender
                    .send(RoomEventCacheGenericUpdate { room_id });
            }
        };

        // The listener starts within the first round.
        for id in [event_id!("$1"), event_id!("$2"), event_id!("$3")] {
            flood();
            let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.org"));
            let update = JoinedRoomUpdate {
                timeline: Timeline {
                    events: vec![f.text_msg("hello").event_id(id).into()],
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut updates = RoomUpdates::default();
            updates.joined.insert(room_id.to_owned(), update);
            event_cache.inner.handle_room_updates(updates).await.unwrap();
            flood();

            let follows = async {
                while values.get().await.event_id().as_deref() != Some(id) {
                    values.next().await.unwrap();
                }
            };
            tokio::time::timeout(Duration::from_secs(5), follows)
                .await
                .expect("the latest event does not follow any more");
        }
    }

    /// Updates were missed, none of them of the rooms looked at: that the event
    /// cache holds nothing of an invite, or of a room whose events were lost,
    /// leaves their latest event as it is.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_missed_updates_of_another_room_erase_no_latest_event() {
        use matrix_sdk_base::latest_event::LatestEventValue;
        use matrix_sdk_test::InvitedRoomBuilder;

        let server = crate::test_utils::mocks::MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let event_cache = client.event_cache().unwrap();
        let latest_events = client.latest_events().await.unwrap();
        let user_id = client.user_id().unwrap().to_owned();

        let invited = room_id!("!invited:example.org");
        let mut values =
            latest_events.listen_and_subscribe_to_room(invited).await.unwrap().unwrap();
        let invite = EventFactory::new()
            .room(invited)
            .member(user_id!("@alice:example.org"))
            .invited(&user_id);
        server.sync_room(&client, InvitedRoomBuilder::new(invited).add_state_event(invite)).await;
        tokio::time::timeout(Duration::from_secs(5), values.next()).await.unwrap();
        let invited = client.get_room(invited).unwrap();
        assert_matches!(invited.latest_event(), LatestEventValue::RemoteInvite { .. });

        let joined = room_id!("!joined:example.org");
        let room = client.base_client().get_or_create_room(joined, RoomState::Joined);
        let f = EventFactory::new().room(joined).sender(user_id!("@alice:example.org"));
        let mut info = room.clone_info();
        info.set_latest_event(LatestEventValue::Remote(
            f.text_msg("hello").event_id(event_id!("$1")).into_event(),
        ));
        room.update_room_info(|_| (info, Default::default())).await;
        assert!(latest_events.listen_to_room(joined).await.unwrap());

        // A third room is updated after that: its latest event is computed
        // last, so the others were looked at by then.
        let last = room_id!("!last:example.org");
        client.base_client().get_or_create_room(last, RoomState::Joined);
        let mut values = latest_events.listen_and_subscribe_to_room(last).await.unwrap().unwrap();
        sleep(Duration::from_millis(100)).await;
        for _ in 0..200 {
            let room_id = room_id!("!elsewhere:example.org").to_owned();
            let _ = event_cache
                .inner
                .generic_update_sender
                .send(RoomEventCacheGenericUpdate { room_id });
        }
        let f = EventFactory::new().room(last).sender(user_id!("@alice:example.org"));
        let update = JoinedRoomUpdate {
            timeline: Timeline {
                events: vec![f.text_msg("hello").event_id(event_id!("$2")).into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let mut updates = RoomUpdates::default();
        updates.joined.insert(last.to_owned(), update);
        sleep(Duration::from_millis(100)).await;
        event_cache.inner.handle_room_updates(updates).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), values.next()).await.unwrap();

        assert_matches!(invited.latest_event(), LatestEventValue::RemoteInvite { .. });
        assert_eq!(room.latest_event().event_id().as_deref(), Some(event_id!("$1")));
        // They were looked at, and do not stay loaded for that.
        let by_room = event_cache.inner.by_room.read().await;
        assert!(by_room.get(joined).unwrap().room.is_unreferenced());
    }

    /// Whoever reads a room because of an update loads it: with more rooms than
    /// stay loaded, updates for rooms loaded again would never end.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_a_room_loaded_again_is_not_announced() {
        let client = logged_in_client(None).await;
        let rooms = [room_id!("!r1:example.org"), room_id!("!r2:example.org")];
        for room_id in rooms {
            client.base_client().get_or_create_room(room_id, RoomState::Joined);
        }
        let event_cache = client.event_cache().unwrap();
        event_cache.inner.max_cached_rooms.store(1, std::sync::atomic::Ordering::Relaxed);
        let says = async |room_id: &ruma::RoomId, id: &ruma::EventId| {
            let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.org"));
            let update = JoinedRoomUpdate {
                timeline: Timeline {
                    events: vec![f.text_msg("hello").event_id(id).into()],
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut updates = RoomUpdates::default();
            updates.joined.insert(room_id.to_owned(), update);
            event_cache.inner.handle_room_updates(updates).await.unwrap();
        };
        says(rooms[0], event_id!("$1")).await;
        says(rooms[1], event_id!("$2")).await;

        let mut updates = event_cache.subscribe_to_room_generic_updates();
        for _ in 0..3 {
            for (room_id, id) in rooms.into_iter().zip([event_id!("$1"), event_id!("$2")]) {
                assert!(!event_cache.inner.by_room.read().await.contains_key(room_id));
                let (room, _drop_handles) = event_cache.room(room_id).await.unwrap();
                assert!(room.find_event(id).await.unwrap().is_some());
            }
        }
        assert!(updates.is_empty(), "a room loaded again changed nothing");

        // What comes for a room that is not loaded is news, once.
        assert!(!event_cache.inner.by_room.read().await.contains_key(rooms[0]));
        says(rooms[0], event_id!("$3")).await;
        assert_eq!(updates.recv().await.unwrap().room_id, rooms[0]);
        assert!(updates.is_empty());
    }

    /// A deletion learned elsewhere than from the room's sync, of a message
    /// that is only in the store: no loaded event changes, but the room is told
    /// of, and what was deleted is known by then.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_deletion_of_a_message_only_stored_is_announced() {
        let client = logged_in_client(None).await;
        let room_id = room_id!("!r1:example.org");
        client.base_client().get_or_create_room(room_id, RoomState::Joined);
        let event_cache = client.event_cache().unwrap();
        // The second sync left some out: only what it brought stays loaded.
        for (id, limited) in [(event_id!("$old"), false), (event_id!("$new"), true)] {
            let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.org"));
            let update = JoinedRoomUpdate {
                timeline: Timeline {
                    events: vec![f.text_msg("hello").event_id(id).into()],
                    limited,
                    prev_batch: limited.then(|| "gap".to_owned()),
                },
                ..Default::default()
            };
            let mut updates = RoomUpdates::default();
            updates.joined.insert(room_id.to_owned(), update);
            event_cache.inner.handle_room_updates(updates).await.unwrap();
        }
        let (room, _drop_handles) = event_cache.room(room_id).await.unwrap();
        let loaded = room.events().await.unwrap();
        assert!(loaded.iter().all(|event| event.event_id() != Some(event_id!("$old"))));
        assert!(!event_cache.is_known_deleted(room_id, event_id!("$old")));

        let mut updates = event_cache.subscribe_to_room_generic_updates();
        let deleted = event_id!("$old").to_owned();
        event_cache.apply_known_redactions(room_id, &[deleted.clone()]).await.unwrap();
        assert_eq!(updates.try_recv().unwrap().room_id, room_id);
        assert!(updates.is_empty(), "told once");
        assert!(event_cache.is_known_deleted(room_id, &deleted));
        let old = room.find_event(event_id!("$old")).await.unwrap().unwrap();
        assert!(old.raw().deserialize().unwrap().is_redacted());

        // One that is loaded is told of once as well. One that was deleted
        // before, and one nobody has, are no change of the room.
        for (id, told) in
            [(event_id!("$new"), 1), (event_id!("$old"), 0), (event_id!("$absent"), 0)]
        {
            event_cache.apply_known_redactions(room_id, &[id.to_owned()]).await.unwrap();
            assert_eq!(updates.len(), told, "{id}");
            while updates.try_recv().is_ok() {}
        }

        event_cache.forget_room(room_id).await.unwrap();
        assert!(!event_cache.is_known_deleted(room_id, event_id!("$old")));
    }

    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_by_room_eviction_protects_active_subscribers_and_holds() {
        let client = logged_in_client(None).await;
        let r1 = room_id!("!sub:saucisse.bzh");
        let r2 = room_id!("!hold:saucisse.bzh");
        let r3 = room_id!("!idle:saucisse.bzh");
        for r in [r1, r2, r3] {
            client.base_client().get_or_create_room(r, RoomState::Joined);
        }

        let event_cache = client.event_cache().unwrap();
        event_cache.inner.max_cached_rooms.store(1, std::sync::atomic::Ordering::Relaxed);

        let (room1, _drop1) = event_cache.room(r1).await.unwrap();
        let (_events1, sub1) = room1.subscribe().await.unwrap();

        let (room2, _drop2) = event_cache.room(r2).await.unwrap();
        let hold2 = room2.hold().await.unwrap();

        // Opening r3 must NOT evict r1 (subscribed) or r2 (held).
        {
            let (_room3, _drop3) = event_cache.room(r3).await.unwrap();
        }
        {
            let by_room = event_cache.inner.by_room.read().await;
            assert!(by_room.contains_key(r1), "subscribed room must not be evicted");
            assert!(by_room.contains_key(r2), "held room must not be evicted");
            assert!(by_room.contains_key(r3));
        }

        // Release r1 and r2; the auto-shrink task evicts cold rooms back down to the cap.
        drop(sub1);
        drop(room1);
        drop(hold2);
        drop(room2);

        matrix_sdk_common::timeout::timeout(
            async {
                while event_cache.inner.by_room.read().await.len() > 1 {
                    sleep(Duration::from_millis(10)).await;
                }
            },
            Duration::from_secs(5),
        )
        .await
        .expect("cold rooms should be evicted down to cap after subscribers and holds drop");
    }

    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_event_focused_idle_cleanup() {
        use crate::{
            event_cache::EventFocusThreadMode,
            test_utils::mocks::{MatrixMockServer, RoomContextResponseTemplate},
        };

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = room_id!("!focus:example.org");
        let target = event_id!("$focused");
        let f = EventFactory::new().room(room_id).sender(user_id!("@writer:example.org"));
        server.sync_room(&client, JoinedRoomBuilder::new(room_id)).await;
        server
            .mock_room_event_context()
            .match_event_id()
            .ok(RoomContextResponseTemplate::new(f.text_msg("hello").event_id(target).into()))
            .mount()
            .await;

        let event_cache = client.event_cache().unwrap();
        let (focused, _drop_handles) = event_cache
            .event_focused(room_id, target, EventFocusThreadMode::Automatic, 5)
            .await
            .unwrap();
        let (_events, rx) = focused.subscribe().await.unwrap();

        {
            let caches = event_cache.inner.all_caches_for_room(room_id).await.unwrap();
            assert_eq!(caches.event_focused.read().await.len(), 1);
        }

        // Dropping the receiver and handle triggers idle eviction via auto-shrink.
        drop(rx);
        drop(focused);

        matrix_sdk_common::timeout::timeout(
            async {
                loop {
                    let len = {
                        let caches = event_cache.inner.all_caches_for_room(room_id).await.unwrap();
                        caches.event_focused.read().await.len()
                    };
                    if len == 0 {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            },
            Duration::from_secs(5),
        )
        .await
        .expect("idle event_focused cache should be evicted once handle and subscriber drop");

        // Focusing the same event again cleanly reloads without `CacheStateAlreadyExists`.
        let (focused_again, _drop_handles) = event_cache
            .event_focused(room_id, target, EventFocusThreadMode::Automatic, 5)
            .await
            .unwrap();
        assert_eq!(focused_again.events().await.unwrap().len(), 1);
    }

    /// Changed for Dirac: the idle thread cap is for native targets only.
    #[async_test]
    async fn test_threads_idle_cap_is_native_only() {
        #[cfg(not(target_family = "wasm"))]
        assert_eq!(super::caches::MAX_IDLE_THREADS_PER_ROOM, Some(4));
        #[cfg(target_family = "wasm")]
        assert_eq!(super::caches::MAX_IDLE_THREADS_PER_ROOM, None);
    }

    #[async_test]
    async fn test_threads_idle_cap_evicts_and_reloads() {
        let client = logged_in_client(None).await;
        let room_id = room_id!("!threads:saucisse.bzh");
        client.base_client().get_or_create_room(room_id, RoomState::Joined);

        let event_cache = client.event_cache().unwrap();
        let sender = user_id!("@alice:saucisse.bzh");
        let f = EventFactory::new().room(room_id).sender(sender);

        let roots = [
            event_id!("$t0"),
            event_id!("$t1"),
            event_id!("$t2"),
            event_id!("$t3"),
            event_id!("$t4"),
            event_id!("$t5"),
        ];
        let replies = [
            event_id!("$r0"),
            event_id!("$r1"),
            event_id!("$r2"),
            event_id!("$r3"),
            event_id!("$r4"),
            event_id!("$r5"),
        ];

        // Keep thread 0 actively subscribed so it is protected from idle eviction.
        let (thread0, _drop0) = event_cache.thread(room_id, roots[0]).await.unwrap();
        let (_ev0, _sub0) = thread0.subscribe().await.unwrap();

        // Sync a root and a threaded reply for each of the 6 threads in order so
        // LRU ordering is deterministic (`t1` is the oldest idle thread).
        for i in 0..roots.len() {
            let mut updates = RoomUpdates::default();
            updates.joined.insert(
                room_id.to_owned(),
                JoinedRoomUpdate {
                    timeline: Timeline {
                        events: vec![
                            f.text_msg(format!("root {i}")).event_id(roots[i]).into(),
                            f.text_msg(format!("reply {i}"))
                                .in_thread(roots[i], roots[i])
                                .event_id(replies[i])
                                .into(),
                        ],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
            event_cache.inner.handle_room_updates(updates).await.unwrap();
        }

        {
            let caches = event_cache.inner.all_caches_for_room(room_id).await.unwrap();
            let threads = caches.threads.read().await;
            assert!(threads.contains_key(roots[0]), "subscribed thread must stay loaded");
            match super::caches::MAX_IDLE_THREADS_PER_ROOM {
                // Subscribed thread 0 + at most 4 idle threads (t2..t5); oldest idle t1 evicted.
                Some(max) => {
                    assert_eq!(max, 4);
                    assert!(
                        !threads.contains_key(roots[1]),
                        "oldest idle thread t1 should be evicted"
                    );
                    assert!(
                        threads.len() <= 5,
                        "expected at most 1 subscribed + 4 idle threads, got {}",
                        threads.len()
                    );
                }
                // Changed for Dirac: on WASM no thread is evicted, as no room is.
                None => assert_eq!(threads.len(), roots.len(), "no thread should be evicted"),
            }
        }

        // Re-opening evicted thread t1 cleanly reloads its reply from the store.
        let (thread1, _drop1) = event_cache.thread(room_id, roots[1]).await.unwrap();
        let (evs, _sub1) = thread1.subscribe().await.unwrap();
        assert!(
            evs.iter().any(|e| e.event_id() == Some(replies[1])),
            "evicted thread should reload its persisted reply from store"
        );
    }
}
