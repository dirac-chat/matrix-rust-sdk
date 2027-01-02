// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2020 Damir Jelić
// Copyright 2020 The Matrix.org Foundation C.I.C.
// Copyright 2022 Famedly GmbH
// Copyright 2026 Nordeck IT + Consulting GmbH <info@nordeck.net>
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

#[cfg(feature = "unstable-msc4536")]
use std::sync::OnceLock as StdOnceLock;
use std::{
    collections::{BTreeMap, BTreeSet, btree_map},
    fmt::{self, Debug},
    future::{Future, ready},
    pin::Pin,
    sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock, Weak},
    time::Duration,
};

use async_stream::stream;
use eyeball::{SharedObservable, Subscriber};
use eyeball_im::{Vector, VectorDiff};
use futures_core::Stream;
use futures_util::{StreamExt, future::OptionFuture, join};
use http::StatusCode;
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_base::crypto::{
    DecryptionSettings, store::LockableCryptoStore, store::types::RoomPendingKeyBundleDetails,
    vodozemac::olm,
};
use matrix_sdk_base::{
    BaseClient, DmRoomDefinition, MembershipTicket, RoomInfoNotableUpdate,
    RoomInfoNotableUpdateReasons, RoomState, RoomStateFilter, SendOutsideWasm, ServerMembership,
    SessionMeta, StateStoreDataKey, StateStoreDataValue, StoreError, SyncOutsideWasm,
    ThreadingSupport,
    deserialized_responses::EncryptionInfo,
    event_cache::store::EventCacheStoreLock,
    media::store::MediaStoreLock,
    store::{DynStateStore, RoomLoadSettings, SupportedVersionsResponse, WellKnownResponse},
    sync::{Notification, RoomUpdates},
    task_monitor::TaskMonitor,
};
use matrix_sdk_common::{
    cross_process_lock::{CrossProcessLockConfig, MappedCrossProcessLockState},
    sleep::sleep,
    ttl::TtlValue,
};
#[cfg(feature = "e2e-encryption")]
use ruma::events::{InitialStateEvent, room::encryption::RoomEncryptionEventContent};
use ruma::{
    DeviceId, MilliSecondsSinceUnixEpoch, OwnedDeviceId, OwnedEventId, OwnedRoomId,
    OwnedRoomOrAliasId, OwnedServerName, OwnedUserId, RoomAliasId, RoomId, RoomOrAliasId,
    ServerName, UInt, UserId,
    api::{
        FeatureFlag, MatrixVersion, Metadata, OutgoingRequest, SupportedVersions,
        client::{
            account::whoami,
            alias::{create_alias, delete_alias, get_alias},
            authenticated_media,
            delayed_events::update_delayed_event,
            device::{self, delete_devices, get_devices, update_device},
            directory::{get_public_rooms, get_public_rooms_filtered},
            discovery::{discover_homeserver, get_supported_versions},
            filter::{
                FilterDefinition, RoomEventFilter,
                create_filter::v3::Request as FilterUploadRequest,
            },
            knock::knock_room,
            media,
            membership::{
                get_mutual_rooms, join_room_by_id, join_room_by_id_or_alias, joined_rooms,
            },
            message::get_message_events,
            presence::{get_presence, set_presence as set_presence_status},
            reporting::report_user,
            retention::get_retention_configuration,
            room::create_room,
            rtc::{
                RtcTransport,
                livekit::{delegate_delayed_leave, get_token},
                transports,
            },
            session::login::v3::DiscoveryInfo,
            state::get_state_event_for_key,
            sync::sync_events,
            threads::get_thread_subscriptions_changes,
            uiaa,
            user_directory::search_users,
        },
        error::{ErrorKind, FromHttpResponseError, UnknownTokenErrorData},
        path_builder::PathBuilder,
    },
    assign,
    events::{
        AnySyncStateEvent, AnyToDeviceEvent, StateEventType, ToDeviceEventType,
        beacon_info::OriginalSyncBeaconInfoEvent, direct::DirectUserIdentifier,
        room::encryption::PossiblyRedactedRoomEncryptionEventContent,
        room::history_visibility::HistoryVisibility,
    },
    presence::PresenceState,
    push::Ruleset,
    serde::Raw,
    time::Instant,
};
use serde::de::{DeserializeOwned, Error as _};
use tokio::sync::{
    Mutex, OnceCell, RwLock, RwLockReadGuard, broadcast, mpsc::unbounded_channel, watch,
};
use tracing::{Instrument, Span, debug, error, info, instrument, trace, warn};
use url::Url;

use self::{
    caches::{Cache, CachedValue, ClientCaches},
    futures::SendRequest,
};
#[cfg(feature = "unstable-msc4536")]
use crate::client::global_profiles::GlobalProfileFetcher;
use crate::{
    Account, AuthApi, AuthSession, Error, HttpError, Media, Pusher, RefreshTokenError, Result,
    Room, SessionTokens,
    authentication::{
        AuthCtx, AuthData, ReloadSessionCallback, SaveSessionCallback, matrix::MatrixAuth,
        oauth::OAuth,
    },
    client::{
        homeserver_capabilities::HomeserverCapabilities,
        thread_subscriptions::ThreadSubscriptionCatchup,
    },
    config::{RequestConfig, SyncToken},
    deduplicating_handler::DeduplicatingHandler,
    error::HttpResult,
    event_cache::EventCache,
    event_handler::{
        EventHandler, EventHandlerContext, EventHandlerDropGuard, EventHandlerHandle,
        EventHandlerStore, ObservableEventHandler, SyncEvent,
    },
    http_client::{HttpClient, RequestObserver, SupportedAuthScheme, SupportedPathBuilder},
    latest_events::LatestEvents,
    live_locations_observer::BeaconInfoUpdate,
    media::{MediaError, MediaFetcher},
    notification_settings::NotificationSettings,
    room_preview::RoomPreview,
    send_queue::{SendQueue, SendQueueData},
    sliding_sync::Version as SlidingSyncVersion,
    sync::{RoomUpdate, SyncResponse},
};
#[cfg(feature = "e2e-encryption")]
use crate::{
    cross_process_lock::CrossProcessLock,
    encryption::{
        DuplicateOneTimeKeyErrorMessage, Encryption, EncryptionData, EncryptionSettings,
        VerificationState,
    },
};

#[cfg(feature = "e2e-encryption")]
pub(crate) mod absence;
mod builder;
pub(crate) mod caches;
// Changed for Dirac: the rooms that never get plaintext from this client.
mod encryption_guards;
pub(crate) mod futures;
#[cfg(feature = "unstable-msc4536")]
pub(crate) mod global_profiles;
pub(crate) mod homeserver_capabilities;
pub(crate) mod thread_subscriptions;

pub use self::builder::{ClientBuildError, ClientBuilder, sanitize_server_name};
pub(crate) use self::encryption_guards::{
    EncryptionGuards, Protection, refers_to_unencrypted_media, wall_clock_ms,
};
pub use self::encryption_guards::{
    EncryptionHold, EncryptionWriteGuard, encryption_write_refused,
    initial_state_turns_encryption_on,
};
#[cfg(feature = "experimental-search")]
use crate::search_index::SearchIndex;

/// How long the cached homeserver message retention configuration is
/// considered fresh: 6 hours.
const RETENTION_CONFIGURATION_TTL: Duration = Duration::from_hours(6);

#[cfg(not(target_family = "wasm"))]
type NotificationHandlerFut = Pin<Box<dyn Future<Output = ()> + Send>>;
#[cfg(target_family = "wasm")]
type NotificationHandlerFut = Pin<Box<dyn Future<Output = ()>>>;

#[cfg(not(target_family = "wasm"))]
type NotificationHandlerFn =
    Box<dyn Fn(Notification, Room, Client) -> NotificationHandlerFut + Send + Sync>;
#[cfg(target_family = "wasm")]
type NotificationHandlerFn = Box<dyn Fn(Notification, Room, Client) -> NotificationHandlerFut>;

/// Enum controlling if a loop running callbacks should continue or abort.
///
/// This is mainly used in the [`sync_with_callback`] method, the return value
/// of the provided callback controls if the sync loop should be exited.
///
/// [`sync_with_callback`]: #method.sync_with_callback
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopCtrl {
    /// Continue running the loop.
    Continue,
    /// Break out of the loop.
    Break,
}

/// Changed for Dirac: a refused refresh, as fixed fields only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshRejection {
    /// The HTTP status the homeserver answered the refresh with, if it did.
    pub status: Option<u16>,
    /// Whether it called the token unknown (`M_UNKNOWN_TOKEN`).
    pub unknown_token: bool,
    /// Whether it called that a soft logout.
    pub soft_logout: bool,
    /// The actual refresh response when a second request determined
    /// whether that response ended the session.
    pub answer: Option<RefreshAnswer>,
}

/// A refresh response's fixed, safe diagnostic fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshAnswer {
    /// The refresh response's HTTP status.
    pub status: Option<u16>,
    /// A recognized error code. Other values are discarded.
    pub errcode: Option<RefreshErrcode>,
}

impl RefreshAnswer {
    /// An OAuth 2.0 server's refusal of a refresh token. Its HTTP status is
    /// not kept by the `oauth2` crate.
    pub(crate) fn invalid_grant() -> Self {
        Self { status: None, errcode: Some(RefreshErrcode::InvalidGrant) }
    }
}

impl From<&HttpError> for RefreshAnswer {
    fn from(error: &HttpError) -> Self {
        Self {
            status: error.as_client_api_error().map(|one| one.status_code.as_u16()),
            errcode: match error.client_api_error_kind() {
                Some(ErrorKind::UnknownToken(_)) => Some(RefreshErrcode::UnknownToken),
                Some(ErrorKind::Forbidden) => Some(RefreshErrcode::Forbidden),
                _ => None,
            },
        }
    }
}

/// Errors recognized in a successful end-of-session check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshErrcode {
    /// The token was unknown (`M_UNKNOWN_TOKEN`).
    UnknownToken,
    /// The refresh was forbidden (`M_FORBIDDEN`).
    Forbidden,
    /// An OAuth 2.0 server refused the refresh token (`invalid_grant`).
    InvalidGrant,
}

/// Represents changes that can occur to a `Client`s `Session`.
#[derive(Debug, Clone, PartialEq)]
pub enum SessionChange {
    /// The session's token is no longer valid.
    UnknownToken(UnknownTokenErrorData),
    /// The session's tokens have been refreshed.
    TokensRefreshed,
}

/// Information about the server vendor obtained from the federation API.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ServerVendorInfo {
    /// The server name.
    pub server_name: String,
    /// The server version.
    pub version: String,
}

/// Information about a map tile server advertised by the homeserver through the
/// `tile_server` field of the matrix client well-known (MSC3488).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct TileServerInfo {
    /// The URL of a map tile server's `style.json` file. See the
    /// [Mapbox Style Specification](https://docs.mapbox.com/mapbox-gl-js/style-spec/)
    /// for more details.
    pub map_style_url: String,
}

impl From<discover_homeserver::TileServerInfo> for TileServerInfo {
    fn from(value: discover_homeserver::TileServerInfo) -> Self {
        Self { map_style_url: value.map_style_url }
    }
}

/// An async/await enabled Matrix client.
///
/// All of the state is held in an `Arc` so the `Client` can be cloned freely.
#[derive(Clone)]
pub struct Client {
    pub(crate) inner: Arc<ClientInner>,
}

#[derive(Default)]
pub(crate) struct ClientLocks {
    /// Lock ensuring that only a single room may be marked as a DM at once.
    /// Look at the [`Account::mark_as_dm()`] method for a more detailed
    /// explanation.
    pub(crate) mark_as_dm_lock: Mutex<()>,

    /// Added for Dirac: held by the one request that asks for the devices of
    /// users the sync could not tell of, see `client::absence::DeviceNews`.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) untold_devices_lock: Mutex<()>,

    /// Lock ensuring that only a single image pack may be enabled or disabled
    /// globally at once. Look at the
    /// [`Account::set_image_pack_enabled_globally()`] method for a more
    /// detailed explanation.
    pub(crate) image_pack_rooms_lock: Mutex<()>,

    /// Changed for Dirac: lock ensuring that a single sliding sync asks
    /// about the account's own membership of a room at a time
    /// ([`Client::ask_own_membership`]): each starts the same connection
    /// anew.
    pub(crate) membership_question_lock: Mutex<()>,

    /// Lock ensuring that only a single secret store is getting opened at the
    /// same time.
    ///
    /// This is important so we don't accidentally create multiple different new
    /// default secret storage keys.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) open_secret_store_lock: Mutex<()>,

    /// Changed for Dirac: lock ensuring that a single change of the recovery
    /// key is made, kept, dropped or settled at a time.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) recovery_key_change_lock: Mutex<()>,

    /// Lock ensuring that we're only storing a single secret at a time.
    ///
    /// Take a look at the [`SecretStore::put_secret`] method for a more
    /// detailed explanation.
    ///
    /// [`SecretStore::put_secret`]: crate::encryption::secret_storage::SecretStore::put_secret
    #[cfg(feature = "e2e-encryption")]
    pub(crate) store_secret_lock: Mutex<()>,

    /// Lock ensuring that only one method at a time might modify our backup.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) backup_modify_lock: Mutex<()>,

    /// Lock ensuring that we're going to attempt to upload backups for a single
    /// requester.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) backup_upload_lock: Mutex<()>,

    /// Changed for Dirac: one lock per room, held while a room is made ready
    /// for an encrypted event (members, device keys, Olm sessions, the room
    /// key shared). Whoever takes it next does the whole check again for
    /// itself, so a send that comes during a preparation still goes by the
    /// room's members and devices as they are when it runs, and a
    /// preparation that failed does not fail the send.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) room_encryption_ready_locks: StdMutex<BTreeMap<OwnedRoomId, Arc<Mutex<()>>>>,

    /// Changed for Dirac: what the last check of each room before an
    /// encrypted event went by, see `room::futures::KeyStamp`.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) room_key_stamps: StdMutex<BTreeMap<OwnedRoomId, crate::room::futures::Readiness>>,

    /// Lock making sure we're only doing one key claim request at a time.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) key_claim_lock: Mutex<()>,

    /// Handler to ensure that only one members request is running at a time,
    /// given a room.
    pub(crate) members_request_deduplicated_handler: DeduplicatingHandler<OwnedRoomId>,

    /// Changed for Dirac: the member list requests of each room that came
    /// back behind, shared by all who ask, see `Room::sync_members`.
    pub(crate) members_request_waits:
        StdMutex<BTreeMap<OwnedRoomId, crate::room::MembersRequestWait>>,

    /// Changed for Dirac: the rooms of which the homeserver last refused to say
    /// whether they are encrypted, and until when it asked to wait, if it did,
    /// see `Room::encryption_question_wait`.
    pub(crate) encryption_questions_refused: StdMutex<BTreeMap<OwnedRoomId, Option<Instant>>>,

    /// Handler to ensure that only one encryption state request is running at a
    /// time, given a room.
    pub(crate) encryption_state_deduplicated_handler: DeduplicatingHandler<OwnedRoomId>,

    /// Changed for Dirac: the rooms that never get plaintext from this
    /// client, read and changed under this one lock (see
    /// [`Client::require_room_encryption`]).
    pub(crate) encryption_guards: std::sync::Mutex<EncryptionGuards>,

    /// Changed for Dirac: held while what `ClientLocks::encryption_guards`
    /// keeps in the store is read or written.
    pub(crate) encryption_guards_store: Mutex<()>,

    /// Changed for Dirac: makes the store of `ClientLocks::encryption_guards`
    /// fail, for tests.
    #[cfg(test)]
    pub(crate) encryption_store_fails: std::sync::atomic::AtomicBool,

    /// Deduplicating handler for sending read receipts. The string is an
    /// internal implementation detail, see [`Self::send_single_receipt`].
    pub(crate) read_receipt_deduplicated_handler: DeduplicatingHandler<(String, OwnedEventId)>,

    #[cfg(feature = "e2e-encryption")]
    pub(crate) cross_process_crypto_store_lock: OnceCell<CrossProcessLock<LockableCryptoStore>>,

    /// Latest "generation" of data known by the crypto store.
    ///
    /// This is a counter that only increments, set in the database (and can
    /// wrap). It's incremented whenever some process acquires a lock for the
    /// first time. *This assumes the crypto store lock is being held, to avoid
    /// data races on writing to this value in the store*.
    ///
    /// The current process will maintain this value in local memory and in the
    /// DB over time. Observing a different value than the one read in memory,
    /// when reading from the store indicates that somebody else has written
    /// into the database under our feet.
    ///
    /// TODO: this should live in the `OlmMachine`, since it's information
    /// related to the lock. As of today (2023-07-28), we blow up the entire olm
    /// machine when there's a generation mismatch. So storing the generation in
    /// the olm machine would make the client think there's _always_ a mismatch,
    /// and that's why we need to store the generation outside the `OlmMachine`.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) crypto_store_generation: Arc<Mutex<Option<u64>>>,
}

/// Changed for Dirac: how often the sync requests were to be sent again over
/// new connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SyncRenewed {
    /// Because the caller asked ([`Client::renew_sync`]).
    pub(crate) asked: u64,
    /// Because a sync request got no answer.
    pub(crate) silent: u64,
    /// How many times someone came back to wait for what the syncs bring.
    pub(crate) attended: u64,
    /// How many times a homeserver that is left alone for a while was to be
    /// asked now ([`Client::want_sync`]).
    pub(crate) wanted: u64,
    /// Whether the caller asked last because the device lost its network
    /// ([`Client::leave_lost_network`]).
    pub(crate) lost: bool,
    /// Whether what was under way when the network went was sent again then:
    /// a loss, whatever is told of it until the network is back, and the
    /// return are one change.
    pub(crate) left: bool,
}

pub(crate) struct ClientInner {
    /// All the data related to authentication and authorization.
    pub(crate) auth_ctx: Arc<AuthCtx>,

    /// The URL of the server.
    ///
    /// Not to be confused with the `Self::homeserver`. `server` is usually the
    /// server part in a user ID, e.g. with `@mnt_io:matrix.org`, here
    /// `matrix.org` is the server, whilst `matrix-client.matrix.org` is the
    /// homeserver (at the time of writing — 2024-08-28).
    ///
    /// This value is optional depending on how the `Client` has been built. If
    /// it's been built from a homeserver URL directly, we don't know the
    /// server. However, if the `Client` has been built from a server URL or
    /// name, then the homeserver has been discovered, and we know both.
    server: StdRwLock<Option<Url>>,

    /// The URL of the homeserver to connect to.
    ///
    /// This is the URL for the client-server Matrix API.
    homeserver: StdRwLock<Url>,

    /// The sliding sync version.
    sliding_sync_version: StdRwLock<SlidingSyncVersion>,

    /// Default presence state to send with generated sync requests.
    ///
    /// This is process-local. Consumers that create clients in multiple
    /// processes must configure it in each process.
    sync_presence: Arc<StdRwLock<PresenceState>>,

    /// Changed for Dirac: woken when [`Client::set_presence`] changes the
    /// presence of generated sync requests, so that a long-polling sliding
    /// sync request is sent again with it at once.
    pub(crate) sync_presence_changed: Arc<tokio::sync::Notify>,

    /// Changed for Dirac: the times the sync requests under way were to be
    /// sent again over new connections ([`Client::renew_sync`]).
    pub(crate) sync_renewed: watch::Sender<SyncRenewed>,

    /// Changed for Dirac: whether someone uses the app
    /// ([`Client::set_sync_attended`]).
    pub(crate) sync_attended: std::sync::atomic::AtomicBool,

    /// Changed for Dirac: whether the app can be seen
    /// ([`Client::set_sync_in_view`]).
    pub(crate) sync_in_view: std::sync::atomic::AtomicBool,

    /// The underlying HTTP client.
    pub(crate) http_client: HttpClient,

    /// User session data.
    pub(super) base_client: BaseClient,

    /// Collection of in-memory caches for the [`Client`].
    pub(crate) caches: ClientCaches,

    /// Collection of locks individual client methods might want to use, either
    /// to ensure that only a single call to a method happens at once or to
    /// deduplicate multiple calls to a method.
    pub(crate) locks: ClientLocks,

    /// The cross-process lock configuration.
    ///
    /// The SDK provides cross-process store locks (see
    /// [`matrix_sdk_common::cross_process_lock::CrossProcessLock`]) when
    /// [`CrossProcessLockConfig::MultiProcess`] is used.
    ///
    /// If multiple `Client`s are running in different processes, this value
    /// MUST be different for each `Client`.
    cross_process_lock_config: CrossProcessLockConfig,

    /// A mapping of the times at which the current user sent typing notices,
    /// keyed by room.
    pub(crate) typing_notice_times: StdRwLock<BTreeMap<OwnedRoomId, Instant>>,

    /// Event handlers. See `add_event_handler`.
    pub(crate) event_handlers: EventHandlerStore,

    /// Notification handlers. See `register_notification_handler`.
    notification_handlers: RwLock<Vec<NotificationHandlerFn>>,

    /// The sender-side of channels used to receive room updates.
    pub(crate) room_update_channels: StdMutex<BTreeMap<OwnedRoomId, broadcast::Sender<RoomUpdate>>>,

    /// The sender-side of a channel used to observe all the room updates of a
    /// sync response.
    pub(crate) room_updates_sender: broadcast::Sender<RoomUpdates>,

    /// Changed for Dirac: shared `Arc<RoomUpdates>` broadcast so multiple
    /// observers share one allocation per sync instead of deep-cloning.
    pub(crate) room_updates_arc_sender: broadcast::Sender<Arc<RoomUpdates>>,

    /// Changed for Dirac: how far the sync responses have been taken in; see
    /// [`SyncApplied`].
    pub(crate) sync_applied: watch::Sender<SyncApplied>,

    /// Changed for Dirac: the room updates of responses that the stores hold
    /// but the event cache does not hold in whole, oldest first; see
    /// [`SyncApplied::unrecovered`].
    pub(crate) unrecovered_syncs: Arc<StdMutex<std::collections::VecDeque<RoomUpdates>>>,

    /// Changed for Dirac: one recovery of [`Self::unrecovered_syncs`] at a
    /// time.
    pub(crate) recovering_syncs: Mutex<()>,

    /// Changed for Dirac: a response being taken in holds this exclusively,
    /// a reader of what the responses applied holds it shared; see
    /// [`Client::hold_applied_sync`].
    pub(crate) sync_revision: Arc<RwLock<()>>,

    /// Whether the client should update its homeserver URL with the discovery
    /// information present in the login response.
    respect_login_well_known: bool,

    /// Whether all the `.well-known/matrix/client` lookups are disabled.
    ///
    /// See [`ClientBuilder::disable_well_known_lookup`].
    well_known_lookup_disabled: StdRwLock<bool>,

    /// An event that can be listened on to wait for a successful sync. The
    /// event will only be fired if a sync loop is running. Can be used for
    /// synchronization, e.g. if we send out a request to create a room, we can
    /// wait for the sync to get the data to fetch a room object from the state
    /// store.
    pub(crate) sync_beat: event_listener::Event,

    /// Changed for Dirac: whether the homeserver refuses the sliding sync that
    /// brings the rooms.
    pub(crate) rooms_sync_refused: Arc<std::sync::atomic::AtomicBool>,
    /// Added for Dirac: see [`Client::was_away`].
    #[cfg(feature = "e2e-encryption")]
    pub(crate) absence: watch::Sender<absence::Absence>,
    /// Added for Dirac: see [`absence::DeviceNews`].
    #[cfg(feature = "e2e-encryption")]
    pub(crate) device_news: std::sync::Mutex<absence::DeviceNews>,

    /// A central cache for events.
    pub(crate) event_cache: OnceCell<EventCache>,

    /// End-to-end encryption related state.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) e2ee: EncryptionData,

    /// The verification state of our own device.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) verification_state: SharedObservable<VerificationState>,

    /// Whether to enable the experimental support for sending and receiving
    /// encrypted room history on invite, per [MSC4268].
    ///
    /// [MSC4268]: https://github.com/matrix-org/matrix-spec-proposals/pull/4268
    #[cfg(feature = "e2e-encryption")]
    pub(crate) enable_share_history_on_invite: bool,

    /// Data related to the [`SendQueue`].
    ///
    /// [`SendQueue`]: crate::send_queue::SendQueue
    pub(crate) send_queue_data: Arc<SendQueueData>,

    /// The `max_upload_size` value of the homeserver, it contains the max
    /// request size you can send.
    pub(crate) server_max_upload_size: Mutex<OnceCell<UInt>>,

    /// The entry point to get the [`LatestEvent`] of rooms and threads.
    ///
    /// [`LatestEvent`]: crate::latest_event::LatestEvent
    latest_events: OnceCell<LatestEvents>,

    /// Service handling the catching up of thread subscriptions in the
    /// background.
    thread_subscription_catchup: OnceCell<Arc<ThreadSubscriptionCatchup>>,

    /// Service fetching missing global profiles in the background, created
    /// lazily on first use.
    #[cfg(feature = "unstable-msc4536")]
    global_profile_fetcher: StdOnceLock<GlobalProfileFetcher>,

    #[cfg(feature = "experimental-search")]
    /// Handler for [`RoomIndex`]'s of each room
    search_index: SearchIndex,

    /// A monitor for background tasks spawned by the client.
    pub(crate) task_monitor: TaskMonitor,

    /// A sender to notify subscribers about duplicate key upload errors
    /// triggered by requests to /keys/upload.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) duplicate_key_upload_error_sender:
        broadcast::Sender<Option<DuplicateOneTimeKeyErrorMessage>>,

    pub(crate) media_fetcher: RwLock<Arc<dyn MediaFetcher>>,

    /// Changed for Dirac: the media of events deleted while this client ran,
    /// which [`crate::media::Media::get_media_content`] no longer keeps in
    /// the media store: a fetch made just before the deletion must not cache
    /// them again.
    pub(crate) deleted_media: StdMutex<BTreeSet<ruma::OwnedMxcUri>>,

    /// Changed for Dirac: the events deleted while this client ran, by room,
    /// whose media noted later are removed at once
    /// ([`crate::media::Media::note_media_owner`]).
    pub(crate) deleted_media_events: StdMutex<BTreeSet<(OwnedRoomId, OwnedEventId)>>,

    /// Told of the redactions [`Room::redact`] sends.
    pub(crate) redaction_observer:
        std::sync::RwLock<Option<Arc<dyn crate::room::RedactionObserver>>>,

    /// When `Some`, `m.call` auto-sync is enabled and the held
    /// [`AutomaticCallStatus`] owns the event handler registration. Dropping
    /// the `Option` (via [`Client::enable_automatic_call_status`]) drops the
    /// syncer, which drops its `EventHandlerDropGuard`, which deregisters the
    /// handler.
    ///
    /// [`AutomaticCallStatus`]: crate::automatic_call_status::AutomaticCallStatus
    #[cfg(feature = "unstable-msc4426")]
    pub(crate) automatic_call_status:
        StdMutex<Option<crate::automatic_call_status::AutomaticCallStatus>>,
}

impl ClientInner {
    /// Create a new `ClientInner`.
    ///
    /// All the fields passed as parameters here are those that must be cloned
    /// upon instantiation of a sub-client, e.g. a client specialized for
    /// notifications.
    #[allow(clippy::too_many_arguments)]
    async fn new(
        auth_ctx: Arc<AuthCtx>,
        server: Option<Url>,
        homeserver: Url,
        sliding_sync_version: SlidingSyncVersion,
        sync_presence: Arc<StdRwLock<PresenceState>>,
        sync_presence_changed: Arc<tokio::sync::Notify>,
        http_client: HttpClient,
        base_client: BaseClient,
        supported_versions: CachedValue<TtlValue<SupportedVersions>>,
        well_known: CachedValue<TtlValue<Option<WellKnownResponse>>>,
        retention_configuration: Option<TtlValue<get_retention_configuration::msc1763::Response>>,
        respect_login_well_known: bool,
        well_known_lookup_disabled: bool,
        enable_automatic_back_pagination: bool,
        enable_event_cache: bool,
        send_queue: Arc<SendQueueData>,
        #[cfg(feature = "e2e-encryption")] encryption_settings: EncryptionSettings,
        #[cfg(feature = "e2e-encryption")] enable_share_history_on_invite: bool,
        cross_process_lock_config: CrossProcessLockConfig,
        #[cfg(feature = "experimental-search")] search_index_handler: SearchIndex,
        thread_subscription_catchup: OnceCell<Arc<ThreadSubscriptionCatchup>>,
        media_fetcher: Arc<dyn MediaFetcher>,
    ) -> Arc<Self> {
        let caches = ClientCaches {
            supported_versions: Cache::with_value(supported_versions),
            well_known: Cache::with_value(well_known),
            server_metadata: Cache::new(),
            homeserver_capabilities: Cache::new(),
            rtc_transports: Cache::new(),
            retention_configuration: SharedObservable::new(retention_configuration),
        };

        let client = Self {
            server: StdRwLock::new(server),
            homeserver: StdRwLock::new(homeserver),
            auth_ctx,
            sliding_sync_version: StdRwLock::new(sliding_sync_version),
            sync_presence,
            sync_presence_changed,
            sync_renewed: watch::Sender::new(SyncRenewed::default()),
            sync_attended: Default::default(),
            sync_in_view: Default::default(),
            http_client,
            base_client,
            caches,
            locks: Default::default(),
            cross_process_lock_config,
            typing_notice_times: Default::default(),
            event_handlers: Default::default(),
            notification_handlers: Default::default(),
            room_update_channels: Default::default(),
            // A single `RoomUpdates` is sent once per sync, so we assume that
            // 32 is sufficient ballast for all observers to catch up.
            room_updates_sender: broadcast::Sender::new(32),
            room_updates_arc_sender: broadcast::Sender::new(32),
            sync_applied: watch::Sender::new(SyncApplied::default()),
            unrecovered_syncs: Default::default(),
            recovering_syncs: Mutex::new(()),
            sync_revision: Arc::new(RwLock::new(())),
            respect_login_well_known,
            well_known_lookup_disabled: StdRwLock::new(well_known_lookup_disabled),
            sync_beat: event_listener::Event::new(),
            rooms_sync_refused: Arc::default(),
            #[cfg(feature = "e2e-encryption")]
            absence: Default::default(),
            #[cfg(feature = "e2e-encryption")]
            device_news: Default::default(),
            event_cache: OnceCell::new(),
            send_queue_data: send_queue,
            latest_events: OnceCell::new(),
            #[cfg(feature = "e2e-encryption")]
            e2ee: EncryptionData::new(encryption_settings),
            #[cfg(feature = "e2e-encryption")]
            verification_state: SharedObservable::new(VerificationState::Unknown),
            #[cfg(feature = "e2e-encryption")]
            enable_share_history_on_invite,
            server_max_upload_size: Mutex::new(OnceCell::new()),
            #[cfg(feature = "experimental-search")]
            search_index: search_index_handler,
            thread_subscription_catchup,
            #[cfg(feature = "unstable-msc4536")]
            global_profile_fetcher: StdOnceLock::new(),
            task_monitor: TaskMonitor::new(),
            #[cfg(feature = "e2e-encryption")]
            duplicate_key_upload_error_sender: broadcast::channel(1).0,
            media_fetcher: RwLock::new(media_fetcher),
            deleted_media: Default::default(),
            deleted_media_events: Default::default(),
            redaction_observer: Default::default(),
            #[cfg(feature = "unstable-msc4426")]
            automatic_call_status: StdMutex::new(None),
        };

        #[allow(clippy::let_and_return)]
        let client = Arc::new(client);

        #[cfg(feature = "e2e-encryption")]
        client.e2ee.initialize_tasks(&client);

        let init_event_cache = OptionFuture::from(enable_event_cache.then(|| {
            client.event_cache.get_or_init(|| async {
                EventCache::new(
                    &client,
                    client.base_client.event_cache_store().clone(),
                    enable_automatic_back_pagination,
                )
            })
        }));

        let init_thread_subscription_catchup = client
            .thread_subscription_catchup
            .get_or_init(|| ThreadSubscriptionCatchup::new(Client { inner: client.clone() }));

        let _ = join!(init_event_cache, init_thread_subscription_catchup);

        client
    }
}

#[cfg(not(tarpaulin_include))]
impl Debug for Client {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(fmt, "Client")
    }
}

impl Client {
    /// Create a new [`Client`] that will use the given homeserver.
    ///
    /// # Arguments
    ///
    /// * `homeserver_url` - The homeserver that the client should connect to.
    pub async fn new(homeserver_url: Url) -> Result<Self, ClientBuildError> {
        Self::builder().homeserver_url(homeserver_url).build().await
    }

    /// Activate the client.
    ///
    /// A client is considered active when:
    ///
    /// 1. It has a `SessionMeta` (user ID, device ID and access token),
    /// 2. Has loaded cached data from storage,
    /// 3. If encryption is enabled:
    ///    - it initialized or restored its `OlmMachine`,
    ///    - it initialized R2D2 (aka `event_cache::redecryptor::Redecryptor`).
    ///
    /// # Arguments
    ///
    /// - `session_meta` - The meta of a session that the user already has from
    ///   a previous login call.
    /// - `room_load_settings` — Specify how many rooms must be restored; use
    ///   `::default()` if you don't know which value to pick.
    #[cfg_attr(
        feature = "e2e-encryption",
        doc = " - `custom_account` - A custom
  [`matrix_sdk_base::crypto::vodozemac::olm::Account`] to be used for the
  identity and one-time keys of this [`BaseClient`]. If no account is
  provided, a new default one or one from the store will be used. If an
  account is provided and one already exists in the store for this
  [`UserId`]/[`DeviceId`] combination, an error will be raised. This is
  useful if one wishes to create identity keys before knowing the
  user/device IDs, e.g., to use the identity key as the device ID."
    )]
    ///
    /// # Panics
    ///
    /// This method panics if it is called twice.
    ///
    /// [`UserId`]: ruma::UserId
    pub(crate) async fn activate(
        &self,
        session_meta: SessionMeta,
        room_load_settings: RoomLoadSettings,
        #[cfg(feature = "e2e-encryption")] custom_account: Option<olm::Account>,
    ) -> Result<()> {
        // First off, activate the base client.
        self.inner
            .base_client
            .activate(
                session_meta,
                room_load_settings,
                #[cfg(feature = "e2e-encryption")]
                custom_account,
            )
            .await?;

        // Next, activate R2D2 since the `OlmMachine` is now setup.
        #[cfg(feature = "e2e-encryption")]
        if let Some(event_cache) = self.event_cache() {
            event_cache.initialise_redecryptor()?;
        }

        Ok(())
    }

    /// Create a [`WeakClient`], i.e. a weak reference to the [`Client`], for
    /// use in background tasks.
    ///
    /// See doc comment of [`WeakClient`].
    pub fn downgrade(&self) -> WeakClient {
        WeakClient::from_inner(&self.inner)
    }

    /// Returns a subscriber that publishes an event every time the ignore user
    /// list changes.
    pub fn subscribe_to_ignore_user_list_changes(&self) -> Subscriber<Vec<OwnedUserId>> {
        self.inner.base_client.subscribe_to_ignore_user_list_changes()
    }

    /// Create a new [`ClientBuilder`].
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    pub(crate) fn base_client(&self) -> &BaseClient {
        &self.inner.base_client
    }

    /// The [`HttpClient`] used by this client, with its [`RequestConfig`]
    /// retry and concurrency limits.
    ///
    /// Use [`HttpClient::raw()`] to get the underlying [`reqwest::Client`].
    pub fn http_client(&self) -> &HttpClient {
        &self.inner.http_client
    }

    pub(crate) fn locks(&self) -> &ClientLocks {
        &self.inner.locks
    }

    pub(crate) fn auth_ctx(&self) -> &AuthCtx {
        &self.inner.auth_ctx
    }

    /// The cross-process store lock configuration used by this [`Client`].
    ///
    /// The SDK provides cross-process store locks (see
    /// [`matrix_sdk_common::cross_process_lock::CrossProcessLock`]) when this
    /// value is [`CrossProcessLockConfig::MultiProcess`]. Its holder name is
    /// the value used for all cross-process store locks used by this `Client`.
    pub fn cross_process_lock_config(&self) -> &CrossProcessLockConfig {
        &self.inner.cross_process_lock_config
    }

    /// Change the homeserver URL used by this client.
    ///
    /// Note that this will reset [`Client::server`] to `None`.
    ///
    /// # Arguments
    ///
    /// * `homeserver_url` - The new URL to use.
    fn set_homeserver(&self, homeserver_url: Url) {
        let mut homeserver = self.inner.homeserver.write().unwrap();
        let mut server = self.inner.server.write().unwrap();

        *homeserver = homeserver_url;
        *server = None;
    }

    /// Change to a different homeserver and re-resolve well-known.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) async fn switch_homeserver_and_re_resolve_well_known(
        &self,
        homeserver_url: Url,
    ) -> Result<()> {
        self.set_homeserver(homeserver_url);
        self.reset_well_known().await?;
        if let Some(well_known) = self.well_known().await {
            self.set_homeserver(Url::parse(&well_known.homeserver.base_url)?);
        }
        Ok(())
    }

    /// Retrieves a helper component to access the [`HomeserverCapabilities`]
    /// supported or disabled by the homeserver.
    pub fn homeserver_capabilities(&self) -> HomeserverCapabilities {
        HomeserverCapabilities::new(self.clone())
    }

    /// Get the server vendor information from the federation API.
    ///
    /// This method calls the `/_matrix/federation/v1/version` endpoint to get
    /// both the server's software name and version.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::Client;
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// let client = Client::new(homeserver).await?;
    ///
    /// let server_info = client.server_vendor_info(None).await?;
    /// println!(
    ///     "Server: {}, Version: {}",
    ///     server_info.server_name, server_info.version
    /// );
    /// # anyhow::Ok(()) };
    /// ```
    #[cfg(feature = "federation-api")]
    pub async fn server_vendor_info(
        &self,
        request_config: Option<RequestConfig>,
    ) -> HttpResult<ServerVendorInfo> {
        use ruma::api::federation::discovery::get_server_version;

        let res = self
            .send_inner(
                get_server_version::v1::Request::new(),
                request_config,
                Default::default(),
                None,
            )
            .await?;

        // Extract server info, using defaults if fields are missing.
        let server = res.server.unwrap_or_default();
        let server_name_str = server.name.unwrap_or_else(|| "unknown".to_owned());
        let version = server.version.unwrap_or_else(|| "unknown".to_owned());

        Ok(ServerVendorInfo { server_name: server_name_str, version })
    }

    /// Get a copy of the default request config.
    ///
    /// The default request config is what's used when sending requests if no
    /// `RequestConfig` is explicitly passed to [`send`][Self::send] or another
    /// function with such a parameter.
    ///
    /// If the default request config was not customized through
    /// [`ClientBuilder`] when creating this `Client`, the returned value will
    /// be equivalent to [`RequestConfig::default()`].
    pub fn request_config(&self) -> RequestConfig {
        self.inner.http_client.request_config
    }

    /// Check whether the client has been activated.
    ///
    /// A client is considered active when:
    ///
    /// 1. It has a `SessionMeta` (user ID, device ID and access token), i.e. it
    ///    is logged in,
    /// 2. Has loaded cached data from storage,
    /// 3. If encryption is enabled, it also initialized or restored its
    ///    `OlmMachine`, and R2D2 is enabled.
    pub fn is_active(&self) -> bool {
        self.inner.base_client.is_active()
    }

    /// The server used by the client.
    ///
    /// See `Self::server` to learn more.
    pub fn server(&self) -> Option<Url> {
        self.inner.server.read().unwrap().clone()
    }

    /// The homeserver of the client.
    pub fn homeserver(&self) -> Url {
        self.inner.homeserver.read().unwrap().clone()
    }

    /// Get the sliding sync version.
    pub fn sliding_sync_version(&self) -> SlidingSyncVersion {
        self.inner.sliding_sync_version.read().unwrap().clone()
    }

    /// Override the sliding sync version.
    pub fn set_sliding_sync_version(&self, version: SlidingSyncVersion) {
        let mut lock = self.inner.sliding_sync_version.write().unwrap();
        *lock = version;
    }

    /// Get the default presence state used by generated sync requests.
    pub(crate) fn sync_presence(&self) -> PresenceState {
        self.inner.sync_presence.read().unwrap().clone()
    }

    /// Get the Matrix user session meta information.
    ///
    /// If the client is currently logged in, this will return a [`SessionMeta`]
    /// object which contains the user ID and device ID. Otherwise it returns
    /// `None`.
    pub fn session_meta(&self) -> Option<&SessionMeta> {
        self.base_client().session_meta()
    }

    /// Returns a receiver that gets events for each room info update. To watch
    /// for new events, use `receiver.resubscribe()`.
    pub fn room_info_notable_update_receiver(&self) -> broadcast::Receiver<RoomInfoNotableUpdate> {
        self.base_client().room_info_notable_update_receiver()
    }

    /// Returns a receiver of the user IDs whose global profile changed during a
    /// sync. Consumers can use this as a trigger to e.g. merge any global
    /// fields into a user's room profile.
    ///
    /// Requires the Profiles sliding sync extension to be enabled.
    pub fn subscribe_to_global_profile_updates(
        &self,
    ) -> broadcast::Receiver<BTreeSet<OwnedUserId>> {
        self.base_client().subscribe_to_global_profile_updates()
    }

    /// Observe updates to the current user's global profile.
    ///
    /// Emits the current value immediately, then again whenever the user's
    /// global profile changes during sync. When no profile is stored (nothing
    /// received yet) an empty [`UserProfile`] is emitted.
    ///
    /// **Note:** Without the Profiles sliding sync extension enabled only an
    /// empty profile will be emitted and no updates will be published.
    ///
    /// [`UserProfile`]: ruma::profile::UserProfile
    pub fn subscribe_to_own_profile(
        &self,
    ) -> Result<impl Stream<Item = ruma::profile::UserProfile> + use<>> {
        let own_user_id = self.user_id().ok_or(Error::AuthenticationRequired)?.to_owned();
        let mut updates = self.subscribe_to_global_profile_updates();
        let client = self.clone();

        Ok(async_stream::stream! {
            // Emit the initial value.
            match client.state_store().get_global_profile(&own_user_id).await {
                Ok(profile) => yield profile.unwrap_or_default(),
                Err(error) => error!(?error, "Failed to load the stored global profile"),
            }

            loop {
                match updates.recv().await {
                    Ok(updated_user_ids) if !updated_user_ids.contains(&own_user_id) => continue,
                    // Changed for Dirac: missed updates are no end of the
                    // stream, and may have been of this user.
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }

                match client.state_store().get_global_profile(&own_user_id).await {
                    Ok(profile) => yield profile.unwrap_or_default(),
                    Err(error) => error!(?error, "Failed to load the updated global profile"),
                }
            }
        })
    }

    /// Performs a search for users. The search is performed case-insensitively
    /// on user IDs and display names
    ///
    /// # Arguments
    ///
    /// - `search_term` - The search term for the search
    /// - `limit` - The maximum number of results to return. Defaults to 10.
    ///
    /// [user directory]: https://spec.matrix.org/v1.6/client-server-api/#user-directory
    pub async fn search_users(
        &self,
        search_term: &str,
        limit: u64,
    ) -> HttpResult<search_users::v3::Response> {
        let mut request = search_users::v3::Request::new(search_term.to_owned());

        if let Some(limit) = UInt::new(limit) {
            request.limit = limit;
        }

        self.send(request).await
    }

    /// Get the user id of the current owner of the client.
    pub fn user_id(&self) -> Option<&UserId> {
        self.session_meta().map(|s| s.user_id.as_ref())
    }

    /// Get the device ID that identifies the current session.
    pub fn device_id(&self) -> Option<&DeviceId> {
        self.session_meta().map(|s| s.device_id.as_ref())
    }

    /// Get the current access token for this session.
    ///
    /// Will be `None` if the client has not been logged in.
    pub fn access_token(&self) -> Option<String> {
        self.auth_ctx().access_token()
    }

    /// Set the presence state for the current user.
    ///
    /// The presence state is stored as the default used by future generated
    /// sync requests, regardless of `immediate`. The initial default is
    /// [`PresenceState::Online`]. If `immediate` is `true`, this also calls the
    /// Matrix presence endpoint directly. `status_msg` is only sent when
    /// `immediate` is `true`.
    ///
    /// Changed for Dirac: a change cancels the sliding sync requests under way,
    /// which are sent again at once with the new presence, so that a
    /// homeserver which takes the presence from the sync (Tuwunel) learns it
    /// without waiting for the end of a long poll.
    pub async fn set_presence(
        &self,
        presence: PresenceState,
        status_msg: Option<String>,
        immediate: bool,
    ) -> Result<()> {
        let changed = {
            let mut current = self.inner.sync_presence.write().unwrap();
            let changed = *current != presence;
            *current = presence.clone();
            changed
        };
        if changed {
            self.inner.sync_presence_changed.notify_waiters();
        }

        if !immediate {
            return Ok(());
        }

        let user_id = self.user_id().ok_or(Error::AuthenticationRequired)?.to_owned();
        let mut request = set_presence_status::v3::Request::new(user_id, presence);
        request.status_msg = status_msg;

        self.send(request).await?;

        Ok(())
    }

    /// Fetch the presence of a user from the homeserver.
    pub async fn fetch_presence(&self, user_id: &UserId) -> Result<get_presence::v3::Response> {
        let request = get_presence::v3::Request::new(user_id.to_owned());
        Ok(self.send(request).await?)
    }

    /// Get the current tokens for this session.
    ///
    /// To be notified of changes in the session tokens, use
    /// [`Client::subscribe_to_session_changes()`] or
    /// [`Client::set_session_callbacks()`].
    ///
    /// Returns `None` if the client has not been logged in.
    pub fn session_tokens(&self) -> Option<SessionTokens> {
        self.auth_ctx().session_tokens()
    }

    /// Access the authentication API used to log in this client.
    ///
    /// Will be `None` if the client has not been logged in.
    pub fn auth_api(&self) -> Option<AuthApi> {
        match self.auth_ctx().auth_data.get()? {
            AuthData::Matrix => Some(AuthApi::Matrix(self.matrix_auth())),
            AuthData::OAuth(_) => Some(AuthApi::OAuth(self.oauth())),
        }
    }

    /// Get the whole session info of this client.
    ///
    /// Will be `None` if the client has not been logged in.
    ///
    /// Can be used with [`Client::restore_session`] to restore a previously
    /// logged-in session.
    pub fn session(&self) -> Option<AuthSession> {
        match self.auth_api()? {
            AuthApi::Matrix(api) => api.session().map(Into::into),
            AuthApi::OAuth(api) => api.full_session().map(Into::into),
        }
    }

    /// Get a reference to the state store.
    pub fn state_store(&self) -> &DynStateStore {
        self.base_client().state_store()
    }

    /// Get a reference to the event cache store.
    pub fn event_cache_store(&self) -> &EventCacheStoreLock {
        self.base_client().event_cache_store()
    }

    /// Get a reference to the media store.
    pub fn media_store(&self) -> &MediaStoreLock {
        self.base_client().media_store()
    }

    /// Access the native Matrix authentication API with this client.
    pub fn matrix_auth(&self) -> MatrixAuth {
        MatrixAuth::new(self.clone())
    }

    /// Get the account of the current owner of the client.
    pub fn account(&self) -> Account {
        Account::new(self.clone())
    }

    /// Get the encryption manager of the client.
    #[cfg(feature = "e2e-encryption")]
    pub fn encryption(&self) -> Encryption {
        Encryption::new(self.clone())
    }

    /// Get the media manager of the client.
    pub fn media(&self) -> Media {
        Media::new(self.clone())
    }

    /// Get the pusher manager of the client.
    pub fn pusher(&self) -> Pusher {
        Pusher::new(self.clone())
    }

    /// Access the OAuth 2.0 API of the client.
    pub fn oauth(&self) -> OAuth {
        OAuth::new(self.clone())
    }

    /// Register a handler for a specific event type.
    ///
    /// The handler is a function or closure with one or more arguments. The
    /// first argument is the event itself. All additional arguments are
    /// "context" arguments: They have to implement [`EventHandlerContext`].
    /// This trait is named that way because most of the types implementing it
    /// give additional context about an event: The room it was in, its raw form
    /// and other similar things. As two exceptions to this, [`Client`] and
    /// [`EventHandlerHandle`] also implement the `EventHandlerContext` trait so
    /// you don't have to clone your client into the event handler manually and
    /// a handler can decide to remove itself.
    ///
    /// Some context arguments are not universally applicable. A context
    /// argument that isn't available for the given event type will result in
    /// the event handler being skipped and an error being logged. The following
    /// context argument types are only available for a subset of event types:
    ///
    /// - [`Room`] is only available for room-specific events, i.e. not for
    ///   events like global account data events or presence events.
    ///
    /// You can provide custom context via
    /// [`add_event_handler_context`](Client::add_event_handler_context) and
    /// then use [`Ctx<T>`](crate::event_handler::Ctx) to extract the context
    /// into the event handler.
    ///
    /// [`EventHandlerContext`]: crate::event_handler::EventHandlerContext
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::{
    ///     deserialized_responses::EncryptionInfo,
    ///     event_handler::Ctx,
    ///     ruma::{
    ///         events::{
    ///             macros::EventContent,
    ///             push_rules::PushRulesEvent,
    ///             room::{
    ///                 message::SyncRoomMessageEvent,
    ///                 topic::SyncRoomTopicEvent,
    ///                 member::{StrippedRoomMemberEvent, SyncRoomMemberEvent},
    ///             },
    ///         },
    ///         push::Action,
    ///         Int, MilliSecondsSinceUnixEpoch,
    ///     },
    ///     Client, Room,
    /// };
    /// use serde::{Deserialize, Serialize};
    ///
    /// # async fn example(client: Client) {
    /// client.add_event_handler(
    ///     |ev: SyncRoomMessageEvent, room: Room, client: Client| async move {
    ///         // Common usage: Room event plus room and client.
    ///     },
    /// );
    /// client.add_event_handler(
    ///     |ev: SyncRoomMessageEvent, room: Room, encryption_info: Option<EncryptionInfo>| {
    ///         async move {
    ///             // An `Option<EncryptionInfo>` parameter lets you distinguish between
    ///             // unencrypted events and events that were decrypted by the SDK.
    ///         }
    ///     },
    /// );
    /// client.add_event_handler(
    ///     |ev: SyncRoomMessageEvent, room: Room, push_actions: Vec<Action>| {
    ///         async move {
    ///             // A `Vec<Action>` parameter allows you to know which push actions
    ///             // are applicable for an event. For example, an event with
    ///             // `Action::SetTweak(Tweak::Highlight(HighlightTweakValue::Yes))`
    ///             // should be highlighted in the timeline.
    ///         }
    ///     },
    /// );
    /// client.add_event_handler(|ev: SyncRoomTopicEvent| async move {
    ///     // You can omit any or all arguments after the first.
    /// });
    ///
    /// // Registering a temporary event handler:
    /// let handle = client.add_event_handler(|ev: SyncRoomMessageEvent| async move {
    ///     /* Event handler */
    /// });
    /// client.remove_event_handler(handle);
    ///
    /// // Registering custom event handler context:
    /// #[derive(Debug, Clone)] // The context will be cloned for event handler.
    /// struct MyContext {
    ///     number: usize,
    /// }
    /// client.add_event_handler_context(MyContext { number: 5 });
    /// client.add_event_handler(|ev: SyncRoomMessageEvent, context: Ctx<MyContext>| async move {
    ///     // Use the context
    /// });
    ///
    /// // This will handle membership events in joined rooms. Invites are special, see below.
    /// client.add_event_handler(
    ///     |ev: SyncRoomMemberEvent| async move {},
    /// );
    ///
    /// // To handle state events in invited rooms (including invite membership events),
    /// // `StrippedRoomMemberEvent` should be used.
    /// // https://spec.matrix.org/v1.16/client-server-api/#stripped-state
    /// client.add_event_handler(
    ///     |ev: StrippedRoomMemberEvent| async move {},
    /// );
    ///
    /// // Custom events work exactly the same way, you just need to declare
    /// // the content struct and use the EventContent derive macro on it.
    /// #[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
    /// #[ruma_event(type = "org.shiny_new_2fa.token", kind = MessageLike)]
    /// struct TokenEventContent {
    ///     token: String,
    ///     #[serde(rename = "exp")]
    ///     expires_at: MilliSecondsSinceUnixEpoch,
    /// }
    ///
    /// client.add_event_handler(async |ev: SyncTokenEvent, room: Room| -> () {
    ///     todo!("Display the token");
    /// });
    ///
    /// // Event handler closures can also capture local variables.
    /// // Make sure they are cheap to clone though, because they will be cloned
    /// // every time the closure is called.
    /// let data: std::sync::Arc<str> = "MyCustomIdentifier".into();
    ///
    /// client.add_event_handler(move |ev: SyncRoomMessageEvent | async move {
    ///     println!("Calling the handler with identifier {data}");
    /// });
    /// # }
    /// ```
    pub fn add_event_handler<Ev, Ctx, H>(&self, handler: H) -> EventHandlerHandle
    where
        Ev: SyncEvent + DeserializeOwned + SendOutsideWasm + 'static,
        H: EventHandler<Ev, Ctx>,
    {
        self.add_event_handler_impl(handler, None)
    }

    /// Register a handler for a specific room, and event type.
    ///
    /// This method works the same way as
    /// [`add_event_handler`][Self::add_event_handler], except that the handler
    /// will only be called for events in the room with the specified ID. See
    /// that method for more details on event handler functions.
    ///
    /// `client.add_room_event_handler(room_id, hdl)` is equivalent to
    /// `room.add_event_handler(hdl)`. Use whichever one is more convenient in
    /// your use case.
    pub fn add_room_event_handler<Ev, Ctx, H>(
        &self,
        room_id: &RoomId,
        handler: H,
    ) -> EventHandlerHandle
    where
        Ev: SyncEvent + DeserializeOwned + SendOutsideWasm + 'static,
        H: EventHandler<Ev, Ctx>,
    {
        self.add_event_handler_impl(handler, Some(room_id.to_owned()))
    }

    /// Observe a specific event type.
    ///
    /// `Ev` represents the kind of event that will be observed. `Ctx`
    /// represents the context that will come with the event. It relies on the
    /// same mechanism as [`Client::add_event_handler`]. The main difference is
    /// that it returns an [`ObservableEventHandler`] and doesn't require a
    /// user-defined closure. It is possible to subscribe to the
    /// [`ObservableEventHandler`] to get an [`EventHandlerSubscriber`], which
    /// implements a [`Stream`]. The `Stream::Item` will be of type `(Ev, Ctx)`.
    ///
    /// Be careful that only the most recent value can be observed. Subscribers
    /// are notified when a new value is sent, but there is no guarantee that
    /// they will see all values.
    ///
    /// # Example
    ///
    /// Let's see a classical usage:
    ///
    /// ```
    /// use futures_util::StreamExt as _;
    /// use matrix_sdk::{
    ///     Client, Room,
    ///     ruma::{events::room::message::SyncRoomMessageEvent, push::Action},
    /// };
    ///
    /// # async fn example(client: Client) -> Option<()> {
    /// let observer =
    ///     client.observe_events::<SyncRoomMessageEvent, (Room, Vec<Action>)>();
    ///
    /// let mut subscriber = observer.subscribe();
    ///
    /// let (event, (room, push_actions)) = subscriber.next().await?;
    /// # Some(())
    /// # }
    /// ```
    ///
    /// Now let's see how to get several contexts that can be useful for you:
    ///
    /// ```
    /// use matrix_sdk::{
    ///     Client, Room,
    ///     deserialized_responses::EncryptionInfo,
    ///     ruma::{
    ///         events::room::{
    ///             message::SyncRoomMessageEvent, topic::SyncRoomTopicEvent,
    ///         },
    ///         push::Action,
    ///     },
    /// };
    ///
    /// # async fn example(client: Client) {
    /// // Observe `SyncRoomMessageEvent` and fetch `Room` + `Client`.
    /// let _ = client.observe_events::<SyncRoomMessageEvent, (Room, Client)>();
    ///
    /// // Observe `SyncRoomMessageEvent` and fetch `Room` + `EncryptionInfo`
    /// // to distinguish between unencrypted events and events that were decrypted
    /// // by the SDK.
    /// let _ = client
    ///     .observe_events::<SyncRoomMessageEvent, (Room, Option<EncryptionInfo>)>(
    ///     );
    ///
    /// // Observe `SyncRoomMessageEvent` and fetch `Room` + push actions.
    /// // For example, an event with `Action::SetTweak(Tweak::Highlight(HighlightTweakValue::Yes))`
    /// // should be highlighted in the timeline.
    /// let _ =
    ///     client.observe_events::<SyncRoomMessageEvent, (Room, Vec<Action>)>();
    ///
    /// // Observe `SyncRoomTopicEvent` and fetch nothing else.
    /// let _ = client.observe_events::<SyncRoomTopicEvent, ()>();
    /// # }
    /// ```
    ///
    /// [`EventHandlerSubscriber`]: crate::event_handler::EventHandlerSubscriber
    pub fn observe_events<Ev, Ctx>(&self) -> ObservableEventHandler<(Ev, Ctx)>
    where
        Ev: SyncEvent + DeserializeOwned + SendOutsideWasm + SyncOutsideWasm + 'static,
        Ctx: EventHandlerContext + SendOutsideWasm + SyncOutsideWasm + 'static,
    {
        self.observe_room_events_impl(None)
    }

    /// Observe a specific room, and event type.
    ///
    /// This method works the same way as [`Client::observe_events`], except
    /// that the observability will only be applied for events in the room with
    /// the specified ID. See that method for more details.
    ///
    /// Be careful that only the most recent value can be observed. Subscribers
    /// are notified when a new value is sent, but there is no guarantee that
    /// they will see all values.
    pub fn observe_room_events<Ev, Ctx>(
        &self,
        room_id: &RoomId,
    ) -> ObservableEventHandler<(Ev, Ctx)>
    where
        Ev: SyncEvent + DeserializeOwned + SendOutsideWasm + SyncOutsideWasm + 'static,
        Ctx: EventHandlerContext + SendOutsideWasm + SyncOutsideWasm + 'static,
    {
        self.observe_room_events_impl(Some(room_id.to_owned()))
    }

    /// Shared implementation for `Client::observe_events` and
    /// `Client::observe_room_events`.
    fn observe_room_events_impl<Ev, Ctx>(
        &self,
        room_id: Option<OwnedRoomId>,
    ) -> ObservableEventHandler<(Ev, Ctx)>
    where
        Ev: SyncEvent + DeserializeOwned + SendOutsideWasm + SyncOutsideWasm + 'static,
        Ctx: EventHandlerContext + SendOutsideWasm + SyncOutsideWasm + 'static,
    {
        // The default value is `None`. It becomes `Some((Ev, Ctx))` once it has
        // a new value.
        let shared_observable = SharedObservable::new(None);

        ObservableEventHandler::new(
            shared_observable.clone(),
            self.event_handler_drop_guard(self.add_event_handler_impl(
                move |event: Ev, context: Ctx| {
                    shared_observable.set(Some((event, context)));

                    ready(())
                },
                room_id,
            )),
        )
    }

    /// Subscribe to future `beacon_info` updates for the current user across
    /// all rooms.
    ///
    /// This stream is push-only: it emits only updates observed during sync
    /// processing. Only the room's current own `beacon_info` is emitted, older
    /// ones replayed in a sync timeline are skipped. The current one may be
    /// emitted again if sync sends it again, e.g. on a new connection.
    pub fn observe_own_beacon_info_updates(
        &self,
    ) -> Result<impl Stream<Item = BeaconInfoUpdate> + use<>> {
        let observer = self.observe_events::<OriginalSyncBeaconInfoEvent, Room>();
        let mut stream = observer.subscribe();
        let own_user_id = self.user_id().ok_or(Error::AuthenticationRequired)?.to_owned();
        Ok(async_stream::stream! {
            let _observer = observer;

            while let Some((event, room)) = stream.next().await {
                if event.state_key != own_user_id {
                    continue;
                }
                // Sync stores the room state before calling event handlers, so
                // anything that isn't the stored one is an older replay.
                let is_current = room
                    .get_user_beacon_info(&own_user_id)
                    .await
                    .is_ok_and(|current| current.event_id == event.event_id);
                if !is_current {
                    continue;
                }
                yield BeaconInfoUpdate {
                    room_id: room.room_id().to_owned(),
                    event_id: event.event_id,
                    content: event.content,
                };
            }
        })
    }

    /// Remove the event handler associated with the handle.
    ///
    /// Note that you **must not** call `remove_event_handler` from the
    /// non-async part of an event handler, that is:
    ///
    /// ```ignore
    /// client.add_event_handler(|ev: SomeEvent, client: Client, handle: EventHandlerHandle| {
    ///     // ⚠ this will cause a deadlock ⚠
    ///     client.remove_event_handler(handle);
    ///
    ///     async move {
    ///         // removing the event handler here is fine
    ///         client.remove_event_handler(handle);
    ///     }
    /// })
    /// ```
    ///
    /// Note also that handlers that remove themselves will still execute with
    /// events received in the same sync cycle.
    ///
    /// # Arguments
    ///
    /// `handle` - The [`EventHandlerHandle`] that is returned when registering
    /// the event handler with [`Client::add_event_handler`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use url::Url;
    /// # use tokio::sync::mpsc;
    /// #
    /// # let homeserver = Url::parse("http://localhost:8080").unwrap();
    /// #
    /// use matrix_sdk::{
    ///     Client, event_handler::EventHandlerHandle,
    ///     ruma::events::room::member::SyncRoomMemberEvent,
    /// };
    /// #
    /// # futures_executor::block_on(async {
    /// # let client = matrix_sdk::Client::builder()
    /// #     .homeserver_url(homeserver)
    /// #     .server_versions([ruma::api::MatrixVersion::V1_0])
    /// #     .build()
    /// #     .await
    /// #     .unwrap();
    ///
    /// client.add_event_handler(
    ///     |ev: SyncRoomMemberEvent,
    ///      client: Client,
    ///      handle: EventHandlerHandle| async move {
    ///         // Common usage: Check arriving Event is the expected one
    ///         println!("Expected RoomMemberEvent received!");
    ///         client.remove_event_handler(handle);
    ///     },
    /// );
    /// # });
    /// ```
    pub fn remove_event_handler(&self, handle: EventHandlerHandle) {
        self.inner.event_handlers.remove(handle);
    }

    /// Create an [`EventHandlerDropGuard`] for the event handler identified by
    /// the given handle.
    ///
    /// When the returned value is dropped, the event handler will be removed.
    pub fn event_handler_drop_guard(&self, handle: EventHandlerHandle) -> EventHandlerDropGuard {
        EventHandlerDropGuard::new(handle, self.clone())
    }

    /// Add an arbitrary value for use as event handler context.
    ///
    /// The value can be obtained in an event handler by adding an argument of
    /// the type [`Ctx<T>`][crate::event_handler::Ctx].
    ///
    /// If a value of the same type has been added before, it will be
    /// overwritten.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::{
    ///     Room, event_handler::Ctx,
    ///     ruma::events::room::message::SyncRoomMessageEvent,
    /// };
    /// # #[derive(Clone)]
    /// # struct SomeType;
    /// # fn obtain_gui_handle() -> SomeType { SomeType }
    /// # let homeserver = url::Url::parse("http://localhost:8080").unwrap();
    /// # futures_executor::block_on(async {
    /// # let client = matrix_sdk::Client::builder()
    /// #     .homeserver_url(homeserver)
    /// #     .server_versions([ruma::api::MatrixVersion::V1_0])
    /// #     .build()
    /// #     .await
    /// #     .unwrap();
    ///
    /// // Handle used to send messages to the UI part of the app
    /// let my_gui_handle: SomeType = obtain_gui_handle();
    ///
    /// client.add_event_handler_context(my_gui_handle.clone());
    /// client.add_event_handler(
    ///     |ev: SyncRoomMessageEvent, room: Room, gui_handle: Ctx<SomeType>| {
    ///         async move {
    ///             // gui_handle.send(DisplayMessage { message: ev });
    ///         }
    ///     },
    /// );
    /// # });
    /// ```
    pub fn add_event_handler_context<T>(&self, ctx: T)
    where
        T: Clone + Send + Sync + 'static,
    {
        self.inner.event_handlers.add_context(ctx);
    }

    /// Register a handler for a notification.
    ///
    /// Similar to [`Client::add_event_handler`], but only allows functions or
    /// closures with exactly the three arguments [`Notification`], [`Room`],
    /// [`Client`] for now.
    pub async fn register_notification_handler<H, Fut>(&self, handler: H) -> &Self
    where
        H: Fn(Notification, Room, Client) -> Fut + SendOutsideWasm + SyncOutsideWasm + 'static,
        Fut: Future<Output = ()> + SendOutsideWasm + 'static,
    {
        self.inner.notification_handlers.write().await.push(Box::new(
            move |notification, room, client| Box::pin((handler)(notification, room, client)),
        ));

        self
    }

    /// Subscribe to all updates for the room with the given ID.
    ///
    /// The returned receiver will receive a new message for each sync response
    /// that contains updates for that room.
    pub fn subscribe_to_room_updates(&self, room_id: &RoomId) -> broadcast::Receiver<RoomUpdate> {
        match self.inner.room_update_channels.lock().unwrap().entry(room_id.to_owned()) {
            btree_map::Entry::Vacant(entry) => {
                let (tx, rx) = broadcast::channel(8);
                entry.insert(tx);
                rx
            }
            btree_map::Entry::Occupied(entry) => entry.get().subscribe(),
        }
    }

    /// Subscribe to all updates to all rooms, whenever any has been received in
    /// a sync response.
    pub fn subscribe_to_all_room_updates(&self) -> broadcast::Receiver<RoomUpdates> {
        self.inner.room_updates_sender.subscribe()
    }

    /// Changed for Dirac: subscribe to all updates to all rooms, shared behind
    /// an [`Arc`] so multiple observers do not deep-clone [`RoomUpdates`] on
    /// every sync.
    pub fn subscribe_to_all_room_updates_shared(&self) -> broadcast::Receiver<Arc<RoomUpdates>> {
        self.inner.room_updates_arc_sender.subscribe()
    }

    /// Changed for Dirac: how far the sync responses have been taken in. A
    /// response is applied once the room infos, the receipts and the event
    /// cache all hold it, before its event handlers run; one that brings
    /// nothing, or only receipts, counts too. A response whose taking in
    /// failed or was cancelled part-way is not applied: it is
    /// [`SyncApplied::unrecovered`] until the client has given the event cache
    /// its room updates again, before the next response.
    pub fn sync_applied(&self) -> watch::Receiver<SyncApplied> {
        self.inner.sync_applied.subscribe()
    }

    /// Changed for Dirac: holds what the sync responses applied, as of now,
    /// until the returned guard is dropped: no response starts being taken
    /// in meanwhile (one being taken in now is waited for). A reader that
    /// reads the room infos and the event cache under it reads them as of
    /// the same responses. A response waits for the guards to go before it
    /// changes anything, so hold one only for as long as a read takes, and
    /// never wait for another one while holding it.
    pub async fn hold_applied_sync(&self) -> AppliedSync {
        let lease = self.inner.sync_revision.clone().read_owned().await;
        AppliedSync { state: *self.inner.sync_applied.borrow(), _lease: lease }
    }

    /// Changed for Dirac: [`Client::hold_applied_sync`] if no response is
    /// being taken in now (nor waiting to be), without waiting; `None`
    /// otherwise.
    pub fn try_hold_applied_sync(&self) -> Option<AppliedSync> {
        let lease = self.inner.sync_revision.clone().try_read_owned().ok()?;
        Some(AppliedSync { state: *self.inner.sync_applied.borrow(), _lease: lease })
    }

    /// Changed for Dirac: marks a sync response as being taken in until the
    /// returned guard is committed or dropped, once no reader holds what the
    /// responses applied ([`Client::hold_applied_sync`]). Public for tests
    /// that hold a response between the room infos and the event cache.
    #[doc(hidden)]
    pub async fn applying_sync(&self) -> ApplyingSync {
        let lease = self.inner.sync_revision.clone().write_owned().await;
        self.inner.sync_applied.send_modify(|state| state.applying += 1);
        ApplyingSync {
            sender: self.inner.sync_applied.clone(),
            unrecovered: self.inner.unrecovered_syncs.clone(),
            stored: None,
            committed: false,
            _lease: lease,
        }
    }

    /// Changed for Dirac: gives the event cache, oldest first, the room
    /// updates of the responses it does not hold in whole. Each one recovered
    /// counts as applied. Stops at the first failure, which stays to be
    /// recovered.
    pub(crate) async fn recover_sync_application(&self) -> Result<()> {
        let _recovering = self.inner.recovering_syncs.lock().await;
        loop {
            let Some(rooms) = self.inner.unrecovered_syncs.lock().unwrap().front().cloned() else {
                return Ok(());
            };
            if let Some(event_cache) = self.event_cache() {
                Box::pin(event_cache.handle_room_updates(rooms)).await?;
            }
            self.inner.unrecovered_syncs.lock().unwrap().pop_front();
            self.inner.sync_applied.send_modify(|state| {
                state.unrecovered = state.unrecovered.saturating_sub(1);
                state.applied += 1;
            });
        }
    }

    /// Subscribe to the custom to-device messages received by this client.
    ///
    /// The returned stream yields every to-device message whose type is one of
    /// `event_types`, or every custom to-device message if `event_types` is
    /// empty, as they are received. A message that was sent encrypted is
    /// yielded decrypted, along with its [`EncryptionInfo`].
    ///
    /// The to-device traffic the SDK uses for its own crypto machinery (room
    /// keys, verification, secret sharing, ...) and the messages it could not
    /// decrypt are never yielded, whatever `event_types` says.
    ///
    /// Forwarding stops once the returned stream is dropped.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async {
    /// # let client: matrix_sdk::Client = unimplemented!();
    /// use std::pin::pin;
    ///
    /// use futures_util::StreamExt;
    /// use matrix_sdk::ruma::events::ToDeviceEventType;
    ///
    /// let messages = client.subscribe_to_custom_to_device_messages(vec![
    ///     ToDeviceEventType::from("io.element.call.encryption_keys"),
    /// ]);
    /// let mut messages = pin!(messages);
    ///
    /// while let Some(message) = messages.next().await {
    ///     let Some(encryption_info) = &message.encryption_info else {
    ///         // The message was not encrypted, don't trust it.
    ///         continue;
    ///     };
    ///     println!("{} sent {}", encryption_info.sender, message.raw.json());
    /// }
    /// # };
    /// ```
    pub fn subscribe_to_custom_to_device_messages(
        &self,
        event_types: Vec<ToDeviceEventType>,
    ) -> impl Stream<Item = ToDeviceMessage> + use<> {
        let (sender, mut receiver) = unbounded_channel();

        // Event handlers can only filter by type for statically-known event
        // content types, so a runtime list of types has to be filtered here
        // instead.
        let handle = self.add_event_handler(
            move |raw: Raw<AnyToDeviceEvent>, encryption_info: Option<EncryptionInfo>| {
                let Ok(Some(event_type)) = raw.get_field::<ToDeviceEventType>("type") else {
                    trace!("Ignoring a to-device message without a type");
                    return ready(());
                };

                if is_internal_to_device_type(&event_type) {
                    trace!(%event_type, "Not forwarding an internal to-device message");
                } else if event_types.is_empty() || event_types.contains(&event_type) {
                    // Ignore the result: it can only fail if the stream was
                    // dropped.
                    let _ = sender.send(ToDeviceMessage { raw, encryption_info });
                }

                ready(())
            },
        );

        let drop_guard = self.event_handler_drop_guard(handle);

        stream! {
            // Deregisters the event handler when the stream is dropped.
            let _drop_guard = drop_guard;

            while let Some(message) = receiver.recv().await {
                yield message;
            }
        }
    }

    pub(crate) async fn notification_handlers(
        &self,
    ) -> RwLockReadGuard<'_, Vec<NotificationHandlerFn>> {
        self.inner.notification_handlers.read().await
    }

    /// Get all the rooms the client knows about.
    ///
    /// This will return the list of joined, invited, and left rooms.
    pub fn rooms(&self) -> Vec<Room> {
        self.base_client().rooms().into_iter().map(|room| Room::new(self.clone(), room)).collect()
    }

    /// Get all the rooms the client knows about, filtered by room state.
    pub fn rooms_filtered(&self, filter: RoomStateFilter) -> Vec<Room> {
        self.base_client()
            .rooms_filtered(filter)
            .into_iter()
            .map(|room| Room::new(self.clone(), room))
            .collect()
    }

    /// Get a stream of all the rooms, in addition to the existing rooms.
    pub fn rooms_stream(&self) -> (Vector<Room>, impl Stream<Item = Vec<VectorDiff<Room>>> + '_) {
        let (rooms, stream) = self.base_client().rooms_stream();

        let map_room = |room| Room::new(self.clone(), room);

        (
            rooms.into_iter().map(map_room).collect(),
            stream.map(move |diffs| diffs.into_iter().map(|diff| diff.map(map_room)).collect()),
        )
    }

    /// Returns the joined rooms this client knows about.
    pub fn joined_rooms(&self) -> Vec<Room> {
        self.rooms_filtered(RoomStateFilter::JOINED)
    }

    /// Returns the invited rooms this client knows about.
    pub fn invited_rooms(&self) -> Vec<Room> {
        self.rooms_filtered(RoomStateFilter::INVITED)
    }

    /// Returns the left rooms this client knows about.
    pub fn left_rooms(&self) -> Vec<Room> {
        self.rooms_filtered(RoomStateFilter::LEFT)
    }

    /// Returns the joined space rooms this client knows about.
    pub fn joined_space_rooms(&self) -> Vec<Room> {
        self.base_client()
            .rooms_filtered(RoomStateFilter::JOINED)
            .into_iter()
            .flat_map(|room| room.is_space().then_some(Room::new(self.clone(), room)))
            .collect()
    }

    /// The total number of client-side computed unread notifications across all
    /// joined rooms. Rooms the user marked as unread by hand count as one each.
    ///
    /// Spaces and rooms that aren't the active version (their successor is
    /// joined, left or banned) are skipped, as room lists hide them and the
    /// user couldn't clear their notifications.
    pub fn total_unread_notifications(&self) -> u64 {
        self.base_client()
            .rooms_filtered(RoomStateFilter::JOINED)
            .iter()
            .map(|room| (room, room.num_unread_notifications().max(room.is_marked_unread().into())))
            // Check whether the room is hidden only for the few rooms that count.
            .filter(|(_, count)| *count > 0)
            .filter(|(room, _)| !room.is_space())
            .filter(|(room, _)| {
                !room
                    .successor_room()
                    .and_then(|successor| self.base_client().get_room(&successor.room_id))
                    .is_some_and(|successor| {
                        matches!(
                            successor.state(),
                            RoomState::Joined | RoomState::Left | RoomState::Banned
                        )
                    })
            })
            .map(|(_, count)| count)
            .sum()
    }

    /// Returns a [`Stream`] containing the total unread notification count
    /// updates, which will be computed at most once every `min_interval` when
    /// new [`RoomInfoNotableUpdate`] items are received, to avoid computing
    /// this value dozens or hundreds of times in a short amount of time.
    pub fn observe_total_unread_notifications(
        &self,
        min_interval: Duration,
    ) -> impl Stream<Item = u64> + use<> {
        let mut update_receiver = self.room_info_notable_update_receiver();
        let this = self.clone();

        stream! {
            // Initial value.
            let mut current = this.total_unread_notifications();

            // Yield the current total.
            yield current;

            // TODO ideally we'd filter `RoomInfoNotableUpdateReasons` here, but several
            //  reasons can cause the unread notifications to change and it's not always
            //  clear when this can happen. So let's not filter them *yet*.
            loop {
                // Drain all updates.
                while update_receiver.try_recv().is_ok() {}

                // Wait `min_interval`.
                sleep(min_interval).await;

                // Wait for an update.
                // Either it arrived while sleeping (the `Recv` future will resolve immediately),
                // or it will arrive in the future.
                //
                // Changed for Dirac: missed updates are updates as well, not
                // the end of the stream.
                if let Err(broadcast::error::RecvError::Closed) = update_receiver.recv().await {
                    break;
                }

                // When we got an update, re-compute the total.
                let next = this.total_unread_notifications();

                if next != current {
                    current = next;

                    // Yield the current total.
                    yield current;
                }
            }
        }
    }
    /// Get a room with the given room id.
    ///
    /// # Arguments
    ///
    /// `room_id` - The unique id of the room that should be fetched.
    pub fn get_room(&self, room_id: &RoomId) -> Option<Room> {
        self.base_client().get_room(room_id).map(|room| Room::new(self.clone(), room))
    }

    /// Gets the preview of a room, whether the current user has joined it or
    /// not.
    pub async fn get_room_preview(
        &self,
        room_or_alias_id: &RoomOrAliasId,
        via: Vec<OwnedServerName>,
    ) -> Result<RoomPreview> {
        let room_id = match <&RoomId>::try_from(room_or_alias_id) {
            Ok(room_id) => room_id.to_owned(),
            Err(alias) => self.resolve_room_alias(alias).await?.room_id,
        };

        if let Some(room) = self.get_room(&room_id) {
            // The cached data can only be trusted if the room state is joined
            // or banned: for invite and knock rooms, no updates will be
            // received for the rooms after the invite/knock action took place
            // so we may have very out to date data for important fields such as
            // `join_rule`. For left rooms, the homeserver should return the
            // latest info.
            match room.state() {
                RoomState::Joined | RoomState::Banned => {
                    return Ok(RoomPreview::from_known_room(&room).await);
                }
                RoomState::Left | RoomState::Invited | RoomState::Knocked => {}
            }
        }

        RoomPreview::from_remote_room(self, room_id, room_or_alias_id, via).await
    }

    /// Resolve a room alias to a room id and a list of servers which know about
    /// it.
    ///
    /// # Arguments
    ///
    /// `room_alias` - The room alias to be resolved.
    pub async fn resolve_room_alias(
        &self,
        room_alias: &RoomAliasId,
    ) -> HttpResult<get_alias::v3::Response> {
        let request = get_alias::v3::Request::new(room_alias.to_owned());
        self.send(request).await
    }

    /// Checks if a room alias is not in use yet.
    ///
    /// Returns:
    ///
    /// - `Ok(true)` if the room alias is available.
    /// - `Ok(false)` if it's not (the resolve alias request returned a `404`
    ///   status code).
    /// - An `Err` otherwise.
    pub async fn is_room_alias_available(&self, alias: &RoomAliasId) -> HttpResult<bool> {
        match self.resolve_room_alias(alias).await {
            // The room alias was resolved, so it's already in use.
            Ok(_) => Ok(false),
            Err(error) => {
                match error.client_api_error_kind() {
                    // The room alias wasn't found, so it's available.
                    Some(ErrorKind::NotFound) => Ok(true),
                    _ => Err(error),
                }
            }
        }
    }

    /// Adds a new room alias associated with a room to the room directory.
    pub async fn create_room_alias(&self, alias: &RoomAliasId, room_id: &RoomId) -> HttpResult<()> {
        let request = create_alias::v3::Request::new(alias.to_owned(), room_id.to_owned());
        self.send(request).await?;
        Ok(())
    }

    /// Removes a room alias from the room directory.
    pub async fn remove_room_alias(&self, alias: &RoomAliasId) -> HttpResult<()> {
        let request = delete_alias::v3::Request::new(alias.to_owned());
        self.send(request).await?;
        Ok(())
    }

    /// Update the homeserver from the login response well-known if needed.
    ///
    /// # Arguments
    ///
    /// - `login_well_known` - The `well_known` field from a successful login
    ///   response.
    pub(crate) fn maybe_update_login_well_known(&self, login_well_known: Option<&DiscoveryInfo>) {
        if self.inner.respect_login_well_known
            && let Some(well_known) = login_well_known
            && let Ok(homeserver) = Url::parse(&well_known.homeserver.base_url)
        {
            self.set_homeserver(homeserver);
        }
    }

    /// Similar to [`Client::restore_session_with`], with
    /// [`RoomLoadSettings::default()`].
    ///
    /// # Panics
    ///
    /// Panics if a session was already restored or logged in.
    #[instrument(skip_all)]
    pub async fn restore_session(&self, session: impl Into<AuthSession>) -> Result<()> {
        self.restore_session_with(session, RoomLoadSettings::default()).await
    }

    /// Restore a session previously logged-in using one of the available
    /// authentication APIs. The number of rooms to restore is controlled by
    /// [`RoomLoadSettings`].
    ///
    /// See the documentation of the corresponding authentication API's
    /// `restore_session` method for more information.
    ///
    /// # Persisting the store
    ///
    /// Restoring a session only reattaches the [`Client`] to its stored state;
    /// it does not recreate that state. If the [`ClientBuilder`] was configured
    /// with a persistent store (for example via
    /// [`ClientBuilder::sqlite_store()`]), the same store must be configured
    /// when the session is restored, otherwise the encryption keys and room
    /// state will not be available. In particular, when the `e2e-encryption`
    /// feature is enabled, restoring on top of an in-memory store will leave
    /// the client unable to send or receive encrypted messages, since the Olm
    /// and outbound group session state cannot be recovered.
    ///
    /// See the [`persist_session`] example for an end-to-end sample of how to
    /// persist a session and its store across runs.
    ///
    /// [`ClientBuilder`]: crate::ClientBuilder
    /// [`ClientBuilder::sqlite_store()`]: crate::ClientBuilder::sqlite_store
    /// [`persist_session`]: https://github.com/matrix-org/matrix-rust-sdk/tree/main/examples/persist_session
    ///
    /// # Panics
    ///
    /// Panics if a session was already restored or logged in.
    #[instrument(skip_all)]
    pub async fn restore_session_with(
        &self,
        session: impl Into<AuthSession>,
        room_load_settings: RoomLoadSettings,
    ) -> Result<()> {
        let session = session.into();
        match session {
            AuthSession::Matrix(session) => {
                Box::pin(self.matrix_auth().restore_session(session, room_load_settings)).await
            }
            AuthSession::OAuth(session) => {
                Box::pin(self.oauth().restore_session(*session, room_load_settings)).await
            }
        }
    }

    /// Changed for Dirac: refreshes the access token a request found refused,
    /// unless another refresh replaced it meanwhile, looked at under the
    /// refresh lock (see
    /// [`crate::authentication::matrix::MatrixAuth::refresh_access_token_replacing`]).
    pub(crate) async fn refresh_expired_access_token(&self) -> Result<(), RefreshTokenError> {
        match self.auth_api() {
            Some(AuthApi::Matrix(api)) => Box::pin(api.refresh_expired_access_token()).await,
            Some(AuthApi::OAuth(api)) => Box::pin(api.refresh_expired_access_token()).await,
            None => Err(RefreshTokenError::RefreshTokenRequired),
        }
    }

    /// Changed for Dirac: refreshes the access token `refused`, which was
    /// refused outside this client's requests, unless another refresh has
    /// replaced it meanwhile (see
    /// [`crate::authentication::matrix::MatrixAuth::refresh_access_token_replacing`]).
    pub async fn refresh_access_token_replacing(
        &self,
        refused: &str,
    ) -> Result<(), RefreshTokenError> {
        match self.auth_api() {
            Some(AuthApi::Matrix(api)) => {
                Box::pin(api.refresh_access_token_replacing(refused)).await
            }
            Some(AuthApi::OAuth(api)) => {
                Box::pin(api.refresh_access_token_replacing(refused)).await
            }
            None => Err(RefreshTokenError::RefreshTokenRequired),
        }
    }

    /// Changed for Dirac: makes one deliberate retry after a refused refresh,
    /// whichever API the session is of.
    pub async fn retry_rejected_refresh(&self) -> Result<(), RefreshTokenError> {
        match self.auth_api() {
            Some(AuthApi::Matrix(api)) => Box::pin(api.retry_rejected_refresh()).await,
            Some(AuthApi::OAuth(api)) => Box::pin(api.retry_rejected_refresh()).await,
            None => Err(RefreshTokenError::RefreshTokenRequired),
        }
    }

    /// Changed for Dirac: for tests, runs `hook` each time a request found its
    /// token refused, after it looked whether another refresh replaced it
    /// and before its own refresh: a test holds it there to let another
    /// refresh end in between.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_unknown_token_hook(
        &self,
        hook: impl Fn() -> futures_util::future::BoxFuture<'static, ()> + Send + Sync + 'static,
    ) {
        *self.inner.auth_ctx.unknown_token_hook.lock().unwrap() = Some(Arc::new(hook));
    }

    /// Refresh the access token using the authentication API used to log into
    /// this session.
    ///
    /// See the documentation of the authentication API's `refresh_access_token`
    /// method for more information.
    pub async fn refresh_access_token(&self) -> Result<(), RefreshTokenError> {
        let Some(auth_api) = self.auth_api() else {
            return Err(RefreshTokenError::RefreshTokenRequired);
        };

        match auth_api {
            AuthApi::Matrix(api) => {
                trace!("Token refresh: Using the homeserver.");
                Box::pin(api.refresh_access_token()).await?;
            }
            AuthApi::OAuth(api) => {
                trace!("Token refresh: Using OAuth 2.0.");
                Box::pin(api.refresh_access_token()).await?;
            }
        }

        Ok(())
    }

    /// Log out the current session using the proper authentication API.
    ///
    /// Once the session is logged out, the background work of the
    /// [`EventCache`] (automatic back-paginations, redecryption of UTDs, search
    /// indexing…) is stopped, since it can't make any request anymore.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is not authenticated or if an error
    /// occurred while making the request to the server.
    pub async fn logout(&self) -> Result<(), Error> {
        let auth_api = self.auth_api().ok_or(Error::AuthenticationRequired)?;
        match auth_api {
            AuthApi::Matrix(matrix_auth) => {
                matrix_auth.logout().await?;
            }
            AuthApi::OAuth(oauth) => oauth.logout().await?,
        }

        if let Some(event_cache) = self.event_cache() {
            event_cache.shut_down();
        }

        Ok(())
    }

    /// Get or upload a sync filter.
    ///
    /// This method will either get a filter ID from the store or upload the
    /// filter definition to the homeserver and return the new filter ID.
    ///
    /// # Arguments
    ///
    /// - `filter_name` - The unique name of the filter, this name will be used
    /// locally to store and identify the filter ID returned by the server.
    /// - `definition` - The filter definition that should be uploaded to the
    /// server if no filter ID can be found in the store.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{
    /// #    Client, config::SyncSettings,
    /// #    ruma::api::client::{
    /// #        filter::{
    /// #           FilterDefinition, LazyLoadOptions, RoomEventFilter, RoomFilter,
    /// #        },
    /// #        sync::sync_events::v3::Filter,
    /// #    }
    /// # };
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com").unwrap();
    /// # let client = Client::new(homeserver).await.unwrap();
    /// let mut filter = FilterDefinition::default();
    ///
    /// // Let's enable member lazy loading.
    /// filter.room.state.lazy_load_options =
    ///     LazyLoadOptions::Enabled { include_redundant_members: false };
    ///
    /// let filter_id = client
    ///     .get_or_upload_filter("sync", filter)
    ///     .await
    ///     .unwrap();
    ///
    /// let sync_settings = SyncSettings::new()
    ///     .filter(Filter::FilterId(filter_id));
    ///
    /// let response = client.sync_once(sync_settings).await.unwrap();
    /// # };
    /// ```
    #[instrument(skip(self, definition))]
    pub async fn get_or_upload_filter(
        &self,
        filter_name: &str,
        definition: FilterDefinition,
    ) -> Result<String> {
        if let Some(filter) = self.inner.base_client.get_filter(filter_name).await? {
            debug!("Found filter locally");
            Ok(filter)
        } else {
            debug!("Didn't find filter locally");
            let user_id = self.user_id().ok_or(Error::AuthenticationRequired)?;
            let request = FilterUploadRequest::new(user_id.to_owned(), definition);
            let response = self.send(request).await?;

            self.inner.base_client.receive_filter_upload(filter_name, &response).await?;

            Ok(response.filter_id)
        }
    }

    /// Prepare to join a room by ID, by getting the current details about it
    async fn prepare_join_room_by_id(&self, room_id: &RoomId) -> Option<PreJoinRoomInfo> {
        // Changed for Dirac: a room this client is in already accepts no
        // invite by being joined again.
        let joined = self.get_room(room_id).is_some_and(|room| room.state() == RoomState::Joined);
        let direct_invite = self.invited_to_direct_chat(room_id).await;
        Some(PreJoinRoomInfo { room_id: room_id.to_owned(), joined, direct_invite })
    }

    /// Changed for Dirac: whether the room is an invite to a direct chat.
    async fn invited_to_direct_chat(&self, room_id: &RoomId) -> bool {
        let Some(room) = self.get_room(room_id) else {
            return false;
        };
        room.state() == RoomState::Invited
            && room.is_direct().await.unwrap_or_else(|e| {
                warn!(%room_id, "is_direct() failed: {e}");
                false
            })
    }

    /// Finish joining a room.
    ///
    /// If the room was an invite that should be marked as a DM, will include it
    /// in the DM event after creating the joined room.
    ///
    /// If encrypted history sharing is enabled, will check to see if we have a
    /// key bundle, and import it if so.
    ///
    /// # Arguments
    ///
    /// - `room_id` - The `RoomId` of the room that was joined.
    /// - `pre_join_room_info` - Information about the room before we joined.
    async fn finish_join_room(
        &self,
        room_id: &RoomId,
        pre_join_room_info: Option<PreJoinRoomInfo>,
        ticket: MembershipTicket,
    ) -> Result<Room> {
        info!(?room_id, ?pre_join_room_info, "Completing room join");
        // Changed for Dirac: what was learned before the join holds only for
        // the room that was looked at. A join by alias can land in another
        // room, if the alias moved meanwhile.
        let pre_join_room_info = pre_join_room_info.filter(|info| {
            let same = info.room_id == room_id;
            if !same {
                warn!(prepared = %info.room_id, "Joined another room than the one prepared for");
            }
            same
        });
        // Changed for Dirac: a sync may bring the joined room before the
        // join's answer is handled, and the invite is gone then.
        let mark_as_dm = pre_join_room_info.as_ref().is_some_and(|info| info.direct_invite)
            || self.invited_to_direct_chat(room_id).await;

        // Changed for Dirac: who sent the invite this join accepted, and when,
        // is one fact with one source, the homeserver after the join (the
        // invite the own join replaced, and the time of the join); the record
        // below holds it, and both the import here and a later one go by
        // that record. Nothing seen before the join stands in for it, and a
        // room this client was in already before the join accepts nothing.
        // Two invites from the same person cannot be told apart this way.
        #[cfg(feature = "e2e-encryption")]
        let accepted = match &pre_join_room_info {
            Some(info) if !info.joined && self.inner.enable_share_history_on_invite => {
                crate::room::shared_room_history::invite_accepted_by_join(self, room_id).await
            }
            _ => None,
        };
        #[cfg(feature = "e2e-encryption")]
        let base_room = match &accepted {
            Some((inviter, at)) => {
                self.base_client()
                    .room_joined_accepting_invite_since(room_id, inviter, *at, Some(ticket))
                    .await?
            }
            None => self.base_client().room_joined_since(room_id, None, Some(ticket)).await?,
        };
        #[cfg(not(feature = "e2e-encryption"))]
        let base_room = self.base_client().room_joined_since(room_id, None, Some(ticket)).await?;
        let room = Room::new(self.clone(), base_room);

        if mark_as_dm {
            room.set_is_direct(true).await?;
        }

        // If we joined following an invite, check if we had previously received
        // a key bundle from the inviter, and import it if so.
        //
        // It's important that we only do this once `BaseClient::room_joined`
        // has completed: see the notes on `BundleReceiverTask::handle_bundle`
        // on avoiding a race.
        #[cfg(feature = "e2e-encryption")]
        if accepted.is_some()
            && let Some(details) =
                self.base_client().get_pending_key_bundle_details_for_room(room_id).await?
            && crate::room::shared_room_history::should_process_room_pending_key_bundle_details(
                &details,
            )
        {
            crate::room::shared_room_history::maybe_accept_key_bundle(&room, &details.inviter)
                .await?;
        }

        Ok(room)
    }

    /// Join a room by `RoomId`.
    ///
    /// Returns the `Room` in the joined state.
    ///
    /// # Arguments
    ///
    /// * `room_id` - The `RoomId` of the room to be joined.
    #[instrument(skip(self))]
    pub async fn join_room_by_id(&self, room_id: &RoomId) -> Result<Room> {
        // See who invited us to this room, if anyone. Note we have to do this
        // before making the `/join` request, otherwise we could race against
        // the sync.
        let pre_join_info = self.prepare_join_room_by_id(room_id).await;

        // A sync result that changes the membership while the join is on its
        // way may be newer than the join.
        let ticket = self.own_membership_ticket();
        let request = join_room_by_id::v3::Request::new(room_id.to_owned());
        let response = self.send(request).await?;
        self.finish_join_room(&response.room_id, pre_join_info, ticket).await
    }

    /// Join a room by `RoomOrAliasId`.
    ///
    /// Returns the `Room` in the joined state.
    ///
    /// # Arguments
    ///
    /// - `alias` - The `RoomId` or `RoomAliasId` of the room to be joined. An
    ///   alias looks like `#name:example.com`.
    /// - `server_names` - The server names to be used for resolving the alias,
    ///   if needs be.
    #[instrument(skip(self))]
    pub async fn join_room_by_id_or_alias(
        &self,
        alias: &RoomOrAliasId,
        server_names: &[OwnedServerName],
    ) -> Result<Room> {
        let room_id = match <&RoomId>::try_from(alias) {
            Ok(room_id) => room_id,
            Err(room_alias) => &self.resolve_room_alias(room_alias).await?.room_id,
        };
        let pre_join_info = self.prepare_join_room_by_id(room_id).await;
        let ticket = self.own_membership_ticket();
        let request = assign!(join_room_by_id_or_alias::v3::Request::new(alias.to_owned()), {
            via: server_names.to_owned(),
        });
        let response = self.send(request).await?;
        self.finish_join_room(&response.room_id, pre_join_info, ticket).await
    }

    /// A ticket to take before asking about, or changing, the account's own
    /// membership of a room. See [`Room::settle_own_membership`].
    pub fn own_membership_ticket(&self) -> MembershipTicket {
        self.base_client().own_membership_ticket()
    }

    /// Asks the homeserver what the account's membership of a room is now,
    /// outside the room list's sliding sync: joined, invited, knocking, left,
    /// banned, with the account's own member event or the invitation's
    /// stripped state where the homeserver gives them.
    ///
    /// No classic `/sync`: on Continuwuity a classic sync from this device
    /// takes the messages queued for it, room keys among them, off the
    /// homeserver before the encryption sync reads them. Instead, in this
    /// order, until one answers:
    ///
    /// 1. The account's own member event, read on its own: the room's current
    ///    state. Synapse gives it for a joined or left room, Tuwunel also for a
    ///    banned one, Continuwuity for a joined room, or any room whose
    ///    history is world readable.
    /// 2. A sliding sync of the room alone, on a connection of its own
    ///    (`chat.dirac.membership`), without extensions, so that nothing
    ///    queued for the device is taken, asking for the account's member
    ///    event by its user ID (Continuwuity does not read `$ME`). Only the
    ///    room's state counts, or its stripped state for an invitation or a
    ///    knock, never an event of its timeline. Synapse and Tuwunel serve a
    ///    room the account is in, invited to, knocking on, left or banned
    ///    from; Continuwuity only one it is in, invited to or knocking on.
    /// 3. When neither gave the account's membership: the homeserver's list
    ///    of joined rooms, asked now. A room on it is joined. A room on it
    ///    that the sliding sync served without the account's member event
    ///    tells nothing more, and the question fails, to be asked again: so
    ///    does any refusal but one that only says the account may not see
    ///    something (`403`, `404`), any failure, and any limit. A room that
    ///    is neither served nor listed is one the account is neither in,
    ///    invited to nor knocking on: left, banned or forgotten.
    /// 4. For such a room whose history the account could read only while
    ///    it was a member (`joined` or `invited` history visibility), who
    ///    removed it and why: the account's latest member event in the
    ///    room's history, a leave or a ban. Continuwuity shows a former member
    ///    the events of that time, and nothing at all of a room whose history
    ///    is `shared`; there the answer is [`ServerMembership::Left`] without
    ///    an event, which may also be a ban. A room whose history visibility
    ///    this client does not hold (the sync left it out) is asked too, and
    ///    a history that fails there is no answer rather than a failed
    ///    question: the room is left all the same.
    ///
    /// Each request is sent once, without the client's retries: a caller that
    /// asks again later decides when, and sees a rate limit as it came. The
    /// sliding sync tells the account's presence as the room list's does.
    pub async fn ask_own_membership(&self, room_id: &RoomId) -> Result<ServerMembership> {
        let own_user_id = self.user_id().ok_or(Error::AuthenticationRequired)?.to_owned();
        let once = || RequestConfig::new().disable_retry();

        // 1. The account's own member event.
        let request = assign!(
            get_state_event_for_key::v3::Request::new(
                room_id.to_owned(),
                StateEventType::RoomMember,
                own_user_id.to_string(),
            ),
            { format: get_state_event_for_key::v3::StateEventFormat::Event }
        );
        match self.send(request).with_request_config(once()).await {
            Ok(response) => {
                let event = response.into_event().cast_unchecked::<AnySyncStateEvent>();
                if let Some(said) = own_member_answer(Some(event), &own_user_id) {
                    return Ok(said);
                }
            }
            Err(error) if not_shown(&error) => {
                debug!(?room_id, "The account's own member event is not shown to it");
            }
            Err(error) => return Err(error.into()),
        }

        // 2. A sliding sync of the room alone.
        let mut request = assign!(sync_events::msc4186::Request::new(), {
            conn_id: Some(MEMBERSHIP_QUESTION_CONNECTION.to_owned()),
            timeout: Some(Duration::ZERO),
            set_presence: self.sync_presence(),
        });
        request.room_subscriptions.insert(
            room_id.to_owned(),
            assign!(sync_events::msc4186::request::RoomSubscription::default(), {
                required_state: vec![
                    (StateEventType::RoomMember, "$ME".to_owned()),
                    (StateEventType::RoomMember, own_user_id.to_string()),
                ],
                timeline_limit: UInt::from(1u32),
            }),
        );
        let mut response = {
            let _one_at_a_time = self.inner.locks.membership_question_lock.lock().await;
            self.send(request).with_request_config(once()).await?
        };
        let served = match response.rooms.remove(room_id) {
            Some(room) => match own_membership_in(room, &own_user_id) {
                Some(said) => return Ok(said),
                None => true,
            },
            None => false,
        };

        // 3. The homeserver's list of joined rooms, asked after the answers
        // above.
        let joined = self
            .send(joined_rooms::v3::Request::new())
            .with_request_config(once())
            .await?
            .joined_rooms;
        if joined.iter().any(|joined| joined == room_id) {
            return Ok(ServerMembership::Joined(None));
        }
        if served {
            return Err(Error::UnknownError(Box::new(MembershipUnclear(room_id.to_owned()))));
        }

        // 4. Who removed the account, and why, where the history shows it.
        let visibility = self.get_room(room_id).map(|room| room.history_visibility());
        let said = match visibility {
            Some(Some(HistoryVisibility::Joined | HistoryVisibility::Invited)) => {
                self.own_leave_in_history(room_id, &own_user_id).await?
            }
            // Not held here: the history may show it, and the room is left
            // whatever it says.
            Some(None) => {
                self.own_leave_in_history(room_id, &own_user_id).await.unwrap_or_else(|error| {
                    debug!(?room_id, ?error, "Could not read the history of a room left");
                    None
                })
            }
            _ => None,
        };
        Ok(said.unwrap_or(ServerMembership::Left(None)))
    }

    /// The account's leave or ban, as the latest of its member events in the
    /// room's history (step 4 of [`Self::ask_own_membership`]), for a room
    /// the homeserver has just said the account is not in. The events of
    /// the room after the account left are not shown to it, so the latest
    /// member event shown is the account's leave or ban, or none. A history
    /// not shown gives none; any other refusal or failure is returned.
    async fn own_leave_in_history(
        &self,
        room_id: &RoomId,
        own_user_id: &UserId,
    ) -> HttpResult<Option<ServerMembership>> {
        let request = assign!(get_message_events::v3::Request::backward(room_id.to_owned()), {
            limit: UInt::from(5u32),
            filter: assign!(RoomEventFilter::default(), {
                types: Some(vec![StateEventType::RoomMember.to_string()]),
            }),
        });
        let response = match self
            .send(request)
            .with_request_config(RequestConfig::new().disable_retry())
            .await
        {
            Ok(response) => response,
            Err(error) if not_shown(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let event = response.chunk.into_iter().find_map(|event| {
            let event = event.cast_unchecked::<AnySyncStateEvent>();
            (event.get_field::<String>("state_key").ok().flatten().as_deref()
                == Some(own_user_id.as_str()))
            .then_some(event)
        });
        Ok(own_member_answer(event, own_user_id).filter(|said| {
            matches!(said, ServerMembership::Left(Some(_)) | ServerMembership::Banned(Some(_)))
        }))
    }

    /// Search the homeserver's directory of public rooms.
    ///
    /// Sends a request to "_matrix/client/r0/publicRooms", returns a
    /// `get_public_rooms::Response`.
    ///
    /// # Arguments
    ///
    /// - `limit` - The number of `PublicRoomsChunk`s in each response.
    /// - `since` - Pagination token from a previous request.
    /// - `server` - The name of the server, if `None` the requested server is
    ///   used.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::Client;
    /// # use url::Url;
    /// # let homeserver = Url::parse("http://example.com").unwrap();
    /// # let limit = Some(10);
    /// # let since = Some("since token");
    /// # let server = Some("servername.com".try_into().unwrap());
    /// # async {
    /// let mut client = Client::new(homeserver).await.unwrap();
    ///
    /// client.public_rooms(limit, since, server).await;
    /// # };
    /// ```
    // TODO: Re-enable once https://github.com/rust-lang/rust-clippy/issues/17812 is resolved.
    // #[cfg_attr(not(target_family = "wasm"), deny(clippy::future_not_send))]
    pub async fn public_rooms(
        &self,
        limit: Option<u32>,
        since: Option<&str>,
        server: Option<&ServerName>,
    ) -> HttpResult<get_public_rooms::v3::Response> {
        let limit = limit.map(UInt::from);

        let request = assign!(get_public_rooms::v3::Request::new(), {
            limit,
            since: since.map(ToOwned::to_owned),
            server: server.map(ToOwned::to_owned),
        });
        self.send(request).await
    }

    /// Create a room with the given parameters.
    ///
    /// Sends a request to `/_matrix/client/r0/createRoom` and returns the
    /// created room.
    ///
    /// If you want to create a direct message with one specific user, you can
    /// use [`create_dm`][Self::create_dm], which is more convenient than
    /// assembling the [`create_room::v3::Request`] yourself.
    ///
    /// If the `is_direct` field of the request is set to `true` and at least
    /// one user is invited, the room will be automatically added to the direct
    /// rooms in the account data.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::{
    ///     Client,
    ///     ruma::api::client::room::create_room::v3::Request as CreateRoomRequest,
    /// };
    /// # use url::Url;
    /// #
    /// # async {
    /// # let homeserver = Url::parse("http://example.com").unwrap();
    /// let request = CreateRoomRequest::new();
    /// let client = Client::new(homeserver).await.unwrap();
    /// assert!(client.create_room(request).await.is_ok());
    /// # };
    /// ```
    pub async fn create_room(&self, request: create_room::v3::Request) -> Result<Room> {
        let invite = request.invite.clone();
        let is_direct_room = request.is_direct;
        // Changed for Dirac: what the homeserver writes after the initial
        // state (see `Client::room_created_with`).
        let given = |field: &Option<String>, kind: &str| {
            field.clone().filter(|_| {
                !request.initial_state.iter().any(|event| {
                    event
                        .get_field::<String>("type")
                        .map_or(true, |found| found.as_deref() == Some(kind))
                })
            })
        };
        let name = given(&request.name, "m.room.name");
        let topic = given(&request.topic, "m.room.topic");

        // Remember the `m.room.encryption` content from the initial state, if
        // the room should be encrypted.
        let encryption_content = request
            .initial_state
            .iter()
            .find(|event| initial_state_turns_encryption_on(event))
            .map(|event| {
                event
                    .get_field::<PossiblyRedactedRoomEncryptionEventContent>("content")?
                    .ok_or_else(|| serde_json::Error::missing_field("content"))
            })
            .transpose()?;

        // Changed for Dirac: sent once, never repeated to recover a lost
        // answer: a repeat could make a second room.
        let request_config = self.request_config().disable_retry();
        let response = self.send(request).with_request_config(request_config).await?;

        // Changed for Dirac: a room created encrypted never gets plaintext
        // from this client, from the moment its ID is known (see
        // `Client::require_room_encryption`); any room created here waits for
        // its settle time before a "not encrypted" is taken.
        // The creation is reported only once the store keeps that: a room
        // reported created and not kept could get plaintext after a
        // restart. Memory holds it either way, and tries to store it again
        // before each send.
        if encryption_content.is_some() {
            self.require_room_encryption(&response.room_id).await?;
        }
        if let Err(error) = self.room_created_here(&response.room_id).await {
            warn!(%error, "could not store when the new room was created");
        }
        self.room_created_with(&response.room_id, name, topic);

        let base_room = self.base_client().get_or_create_room(&response.room_id, RoomState::Joined);

        // Don't let the server decide if this room should be encrypted or not.
        // We know the user requested an encrypted room, so mark it as such.
        if let Some(encryption_content) = encryption_content {
            trace!("Applying the m.room.encryption content to the newly created room");

            base_room
                .update_and_save_room_info(|mut info| {
                    info.set_encryption_event(Some(encryption_content));
                    info.mark_encryption_state_synced();
                    (info, RoomInfoNotableUpdateReasons::empty())
                })
                .await?;
        }

        let joined_room = Room::new(self.clone(), base_room);

        if is_direct_room
            && !invite.is_empty()
            && let Err(error) =
                self.account().mark_as_dm(joined_room.room_id(), invite.as_slice()).await
        {
            // FIXME: Retry in the background
            error!("Failed to mark room as DM: {error}");
        }

        Ok(joined_room)
    }

    /// Create a DM room.
    ///
    /// Convenience shorthand for [`create_room`][Self::create_room] with the
    /// given user being invited, the room marked `is_direct` and both the
    /// creator and invitee getting the default maximum power level.
    ///
    /// If the `e2e-encryption` feature is enabled, the room will also be
    /// encrypted.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The ID of the user to create a DM for.
    pub async fn create_dm(&self, user_id: &UserId) -> Result<Room> {
        #[cfg(feature = "e2e-encryption")]
        let initial_state = vec![
            InitialStateEvent::with_empty_state_key(
                RoomEncryptionEventContent::with_recommended_defaults(),
            )
            .to_raw_any(),
        ];

        #[cfg(not(feature = "e2e-encryption"))]
        let initial_state = vec![];

        let request = assign!(create_room::v3::Request::new(), {
            invite: vec![user_id.to_owned()],
            is_direct: true,
            preset: Some(create_room::v3::RoomPreset::TrustedPrivateChat),
            initial_state,
        });

        self.create_room(request).await
    }

    /// Get the first existing DM room with the given user, if any.
    pub fn get_dm_room(&self, user_id: &UserId) -> Option<Room> {
        self.get_dm_rooms(user_id).next()
    }

    /// Get an iterator with the existing DM rooms for the given user.
    pub fn get_dm_rooms(&self, user_id: &UserId) -> impl Iterator<Item = Room> {
        let rooms = self.joined_rooms();

        let dm_definition = &self.base_client().dm_room_definition;

        // Find the room we share with the `user_id` and only with `user_id`
        let rooms = rooms.into_iter().filter(move |r| {
            let targets = r.direct_targets();
            let targets_match =
                targets.len() == 1 && targets.contains(<&DirectUserIdentifier>::from(user_id));
            match dm_definition {
                DmRoomDefinition::MatrixSpec => targets_match,
                DmRoomDefinition::TwoMembers => {
                    let service_members_count =
                        r.service_members().map(|s| s.len()).unwrap_or_default() as u64;
                    let active_non_service_members =
                        r.active_members_count().saturating_sub(service_members_count);
                    targets_match && active_non_service_members <= 2
                }
            }
        });

        trace!(?user_id, ?rooms, "Found DM rooms with user");
        rooms
    }

    /// Search the homeserver's directory for public rooms with a filter.
    ///
    /// # Arguments
    ///
    /// - `room_search` - The easiest way to create this request is using the
    ///   `get_public_rooms_filtered::Request` itself.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use url::Url;
    /// # use matrix_sdk::Client;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// use matrix_sdk::ruma::{
    ///     api::client::directory::get_public_rooms_filtered, directory::Filter,
    /// };
    /// # let mut client = Client::new(homeserver).await?;
    ///
    /// let mut filter = Filter::new();
    /// filter.generic_search_term = Some("rust".to_owned());
    /// let mut request = get_public_rooms_filtered::v3::Request::new();
    /// request.filter = filter;
    ///
    /// let response = client.public_rooms_filtered(request).await?;
    ///
    /// for room in response.chunk {
    ///     println!("Found room {room:?}");
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn public_rooms_filtered(
        &self,
        request: get_public_rooms_filtered::v3::Request,
    ) -> HttpResult<get_public_rooms_filtered::v3::Response> {
        self.send(request).await
    }

    /// Send an arbitrary request to the server, without updating client state.
    ///
    /// **Warning:** Because this method _does not_ update the client state, it
    /// is important to make sure that you account for this yourself, and use
    /// wrapper methods where available. This method should _only_ be used if a
    /// wrapper method for the endpoint you'd like to use is not available.
    ///
    /// # Arguments
    ///
    /// - `request` - A filled out and valid request for the endpoint to be hit
    /// - `timeout` - An optional request timeout setting, this overrides the
    ///   default request setting if one was set.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// use matrix_sdk::ruma::{api::client::profile, owned_user_id};
    ///
    /// // First construct the request you want to make
    /// // See https://docs.rs/ruma-client-api/latest/ruma_client_api/index.html
    /// // for all available Endpoints
    /// let user_id = owned_user_id!("@example:localhost");
    /// let request = profile::get_profile::v3::Request::new(user_id);
    ///
    /// // Start the request using Client::send()
    /// let response = client.send(request).await?;
    ///
    /// // Check the corresponding Response struct to find out what types are
    /// // returned
    /// # anyhow::Ok(()) };
    /// ```
    pub fn send<Request>(&self, request: Request) -> SendRequest<Request>
    where
        Request: OutgoingRequest + Clone + Debug,
        Request::Authentication: SupportedAuthScheme,
        Request::PathBuilder: SupportedPathBuilder,
        for<'a> <Request::PathBuilder as PathBuilder>::Input<'a>: SendOutsideWasm + SyncOutsideWasm,
        HttpError: From<FromHttpResponseError<Request::EndpointError>>,
    {
        SendRequest {
            client: self.clone(),
            request,
            config: None,
            observer: Default::default(),
            replay: true,
            guard: None,
        }
    }

    /// Changed for Dirac: sends a request that may arrive more than once (a
    /// receipt), and sends it again once after 20 seconds without an answer: a
    /// request or an answer lost on a poor connection would otherwise be
    /// noticed only once the request times out. What was sent before is still
    /// waited for, so that a slow homeserver is not given up, and the first
    /// answer counts. The time the request waits to be sent, as while the
    /// homeserver refuses requests, does not count.
    pub async fn send_until_answered<Request>(
        &self,
        request: Request,
        config: Option<RequestConfig>,
    ) -> HttpResult<Request::IncomingResponse>
    where
        Request: OutgoingRequest + Clone + Debug + SendOutsideWasm + SyncOutsideWasm + 'static,
        Request::Authentication: SupportedAuthScheme,
        Request::PathBuilder: SupportedPathBuilder,
        for<'a> <Request::PathBuilder as PathBuilder>::Input<'a>: SendOutsideWasm + SyncOutsideWasm,
        Request::IncomingResponse: SendOutsideWasm + SyncOutsideWasm,
        HttpError: From<FromHttpResponseError<Request::EndpointError>>,
    {
        let config = config.unwrap_or_else(|| self.request_config());
        self.send(request).with_request_config(config.again_when_silent()).await
    }

    pub(crate) async fn send_inner<Request>(
        &self,
        request: Request,
        config: Option<RequestConfig>,
        observer: RequestObserver,
        guard: Option<crate::http_client::DispatchGuard>,
    ) -> HttpResult<Request::IncomingResponse>
    where
        Request: OutgoingRequest + Debug,
        Request::Authentication: SupportedAuthScheme,
        Request::PathBuilder: SupportedPathBuilder,
        for<'a> <Request::PathBuilder as PathBuilder>::Input<'a>: SendOutsideWasm + SyncOutsideWasm,
        HttpError: From<FromHttpResponseError<Request::EndpointError>>,
    {
        let homeserver = self.homeserver().to_string();
        let access_token = self.access_token();
        let skip_auth = config.map(|c| c.skip_auth).unwrap_or(self.request_config().skip_auth);

        let path_builder_input =
            Request::PathBuilder::get_path_builder_input(self, skip_auth).await?;

        let result = self
            .inner
            .http_client
            .send(
                request,
                config,
                homeserver,
                access_token.as_deref(),
                path_builder_input,
                observer,
                guard,
            )
            .await;

        if let Err(Some(ErrorKind::UnknownToken { .. })) =
            result.as_ref().map_err(HttpError::client_api_error_kind)
            && let Some(access_token) = &access_token
        {
            // Mark the access token as expired.
            self.auth_ctx().set_access_token_expired(access_token);
        }

        result
    }

    fn broadcast_unknown_token(&self, unknown_token_data: &UnknownTokenErrorData) {
        _ = self
            .inner
            .auth_ctx
            .session_change_sender
            .send(SessionChange::UnknownToken(unknown_token_data.clone()));
    }

    /// Fetches server versions from network; no caching.
    pub async fn fetch_server_versions(
        &self,
        request_config: Option<RequestConfig>,
    ) -> HttpResult<get_supported_versions::Response> {
        // Since this was called by the user, try to refresh the access token if
        // necessary.
        self.fetch_server_versions_inner(false, request_config).await
    }

    /// Fetches server versions from network; no caching.
    ///
    /// If the access token is expired and `failsafe` is `false`, this will
    /// attempt to refresh the access token, otherwise this will try to make an
    /// unauthenticated request instead.
    pub(crate) async fn fetch_server_versions_inner(
        &self,
        failsafe: bool,
        request_config: Option<RequestConfig>,
    ) -> HttpResult<get_supported_versions::Response> {
        if !failsafe {
            // `Client::send()` handles refreshing access tokens.
            return self
                .send(get_supported_versions::Request::new())
                .with_request_config(request_config)
                .await;
        }

        let homeserver = self.homeserver().to_string();

        // If we have a fresh access token, try with it first.
        if !request_config.as_ref().is_some_and(|config| config.skip_auth && !config.force_auth)
            && self.auth_ctx().has_valid_access_token()
            && let Some(access_token) = self.access_token()
        {
            let result = self
                .inner
                .http_client
                .send(
                    get_supported_versions::Request::new(),
                    request_config,
                    homeserver.clone(),
                    Some(&access_token),
                    (),
                    Default::default(),
                    None,
                )
                .await;

            if let Err(Some(ErrorKind::UnknownToken { .. })) =
                result.as_ref().map_err(HttpError::client_api_error_kind)
            {
                // If the access token is actually expired, mark it as expired
                // and fallback to the unauthenticated request below.
                self.auth_ctx().set_access_token_expired(&access_token);
            } else {
                // If the request succeeded or it's an other error, just stop
                // now.
                return result;
            }
        }

        // Try without authentication.
        self.inner
            .http_client
            .send(
                get_supported_versions::Request::new(),
                request_config,
                homeserver.clone(),
                None,
                (),
                Default::default(),
                None,
            )
            .await
    }

    /// Fetches client well_known from network; no caching.
    ///
    /// 1. If the [`Client::server`] value is available, we use it to fetch the
    ///    well-known contents.
    /// 2. If it's not, we try extracting the server name from the
    ///    [`Client::user_id`] and building the server URL from it.
    /// 3. If we couldn't get the well-known contents with either the explicit
    ///    server name or the implicit extracted one, we try the homeserver URL
    ///    as a last resort.
    ///
    /// Always returns `None` if well-known lookups were disabled with
    /// [`ClientBuilder::disable_well_known_lookup`].
    pub async fn fetch_client_well_known(&self) -> Option<discover_homeserver::Response> {
        if self.well_known_lookup_disabled() {
            return None;
        }

        let homeserver = self.homeserver();
        let scheme = homeserver.scheme();

        // Use the server name, either an explicit one or an implicit one taken
        // from the user id: sometimes we'll have only the homeserver url
        // available and no server name, but the server name can be extracted
        // from the current user id.
        let server_url = self
            .server()
            .map(|server| server.to_string())
            // If the server name wasn't available, extract it from the user id
            // and build a URL: Reuse the same scheme as the homeserver url
            // does, assuming if it's `http` there it will be the same for the
            // public server url, lacking a better candidate.
            .or_else(|| self.user_id().map(|id| format!("{}://{}", scheme, id.server_name())));

        // If the server name is available, first try using it
        let response = if let Some(server_url) = server_url {
            // First try using the server name
            self.fetch_client_well_known_with_url(server_url).await
        } else {
            None
        };

        // If we didn't get a well-known value yet, try with the homeserver url
        // instead:
        if response.is_none() {
            // Sometimes people configure their well-known directly on the
            // homeserver so use this as a fallback when the server name is
            // unknown.
            warn!(
                "Fetching the well-known from the server name didn't work, using the homeserver url instead"
            );
            self.fetch_client_well_known_with_url(homeserver.to_string()).await
        } else {
            response
        }
    }

    async fn fetch_client_well_known_with_url(
        &self,
        url: String,
    ) -> Option<discover_homeserver::Response> {
        let well_known = self
            .inner
            .http_client
            .send(
                discover_homeserver::Request::new(),
                Some(RequestConfig::short_retry()),
                url,
                None,
                (),
                Default::default(),
                None,
            )
            .await;

        match well_known {
            Ok(well_known) => Some(well_known),
            Err(http_error) => {
                // It is perfectly valid to not have a well-known file. Maybe we
                // should check for a specific error code to be sure?
                warn!("Failed to fetch client well-known: {http_error}");
                None
            }
        }
    }

    /// Load supported versions from storage, or fetch them from network and
    /// cache them.
    ///
    /// If `failsafe` is true, this will try to minimize side effects to avoid
    /// possible deadlocks.
    async fn fetch_supported_versions(
        &self,
        failsafe: bool,
    ) -> HttpResult<SupportedVersionsResponse> {
        let server_versions = self.fetch_server_versions_inner(failsafe, None).await?;
        let supported_versions = SupportedVersionsResponse {
            versions: server_versions.versions,
            unstable_features: server_versions.unstable_features,
        };

        Ok(supported_versions)
    }

    /// Get the Matrix versions and features supported by the homeserver by
    /// fetching them from the server or the cache.
    ///
    /// This is equivalent to calling both [`Client::server_versions()`] and
    /// [`Client::unstable_features()`]. To always fetch the result from the
    /// homeserver, you can call [`Client::fetch_server_versions()`] instead,
    /// and then `.as_supported_versions()` on the response.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use ruma::api::{FeatureFlag, MatrixVersion};
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    ///
    /// let supported = client.supported_versions().await?;
    /// let supports_1_1 = supported.versions.contains(&MatrixVersion::V1_1);
    /// println!("The homeserver supports Matrix 1.1: {supports_1_1:?}");
    ///
    /// let msc_x_feature = FeatureFlag::from("msc_x");
    /// let supports_msc_x = supported.features.contains(&msc_x_feature);
    /// println!("The homeserver supports msc X: {supports_msc_x:?}");
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn supported_versions(&self) -> HttpResult<SupportedVersions> {
        self.supported_versions_inner(false).await
    }

    /// Get the Matrix versions and features supported by the homeserver by
    /// fetching them from the server or the cache.
    ///
    /// If `failsafe` is true, this will try to minimize side effects to avoid
    /// possible deadlocks.
    pub(crate) async fn supported_versions_inner(
        &self,
        failsafe: bool,
    ) -> HttpResult<SupportedVersions> {
        match self.supported_versions_cached_inner(failsafe).await {
            Ok(Some(value)) => {
                return Ok(value);
            }
            Ok(None) => {
                // The cache is empty, make a request.
            }
            Err(error) => {
                warn!("error when loading cached supported versions: {error}");
                // Fallthrough to make a request.
            }
        }

        self.refresh_supported_versions_cache(failsafe).await
    }

    /// Refresh the Matrix versions and features supported by the homeserver in
    /// the cache.
    ///
    /// If `failsafe` is true, this will try to minimize side effects to avoid
    /// possible deadlocks.
    async fn refresh_supported_versions_cache(
        &self,
        failsafe: bool,
    ) -> HttpResult<SupportedVersions> {
        let cached_supported_versions = &self.inner.caches.supported_versions;

        let mut supported_versions_guard = match cached_supported_versions.refresh_lock.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                // There is already a refresh in progress, wait for it to
                // finish.
                let guard = cached_supported_versions.refresh_lock.lock().await;

                if let Err(error) = guard.as_ref() {
                    // There was an error in the previous refresh, return it.
                    return Err(HttpError::Cached(error.clone()));
                }

                // Reuse the data if it was cached and it hasn't expired.
                if let CachedValue::Cached(value) = cached_supported_versions.value()
                    && !value.has_expired()
                {
                    return Ok(value.into_data());
                }

                // The data wasn't cached or has expired, we need to make
                // another request.
                guard
            }
        };

        let response = match self.fetch_supported_versions(failsafe).await {
            Ok(response) => {
                *supported_versions_guard = Ok(());
                TtlValue::new(response)
            }
            Err(error) => {
                let error = Arc::new(error);
                *supported_versions_guard = Err(error.clone());
                return Err(HttpError::Cached(error));
            }
        };

        let supported_versions = response.as_ref().map(|response| response.supported_versions());

        // Only cache the result if the request was authenticated.
        if self.auth_ctx().has_valid_access_token() {
            if let Err(err) = self
                .state_store()
                .set_kv_data(
                    StateStoreDataKey::SupportedVersions,
                    StateStoreDataValue::SupportedVersions(response),
                )
                .await
            {
                warn!("error when caching supported versions: {err}");
            }

            cached_supported_versions.set_value(supported_versions.clone());
        }

        Ok(supported_versions.into_data())
    }

    /// Get the Matrix versions and features supported by the homeserver by
    /// fetching them from the cache.
    ///
    /// For a version of this function that fetches the supported versions and
    /// features from the homeserver if the [`SupportedVersions`] aren't found
    /// in the cache, take a look at the [`Client::supported_versions()`]
    /// method.
    ///
    /// If the data in the cache has expired, this will trigger a background
    /// task to refresh it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use ruma::api::{FeatureFlag, MatrixVersion};
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    ///
    /// let supported =
    ///     if let Some(supported) = client.supported_versions_cached().await? {
    ///         supported
    ///     } else {
    ///         client.fetch_server_versions(None).await?.as_supported_versions()
    ///     };
    ///
    /// let supports_1_1 = supported.versions.contains(&MatrixVersion::V1_1);
    /// println!("The homeserver supports Matrix 1.1: {supports_1_1:?}");
    ///
    /// let msc_x_feature = FeatureFlag::from("msc_x");
    /// let supports_msc_x = supported.features.contains(&msc_x_feature);
    /// println!("The homeserver supports msc X: {supports_msc_x:?}");
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn supported_versions_cached(&self) -> Result<Option<SupportedVersions>, StoreError> {
        self.supported_versions_cached_inner(false).await
    }

    async fn supported_versions_cached_inner(
        &self,
        failsafe: bool,
    ) -> Result<Option<SupportedVersions>, StoreError> {
        let supported_versions_cache = &self.inner.caches.supported_versions;

        let value = if let CachedValue::Cached(cached) = supported_versions_cache.value() {
            cached
        } else if let Some(stored) = self
            .state_store()
            .get_kv_data(StateStoreDataKey::SupportedVersions)
            .await?
            .and_then(|value| value.into_supported_versions())
        {
            let stored = stored.map(|response| response.supported_versions());

            // Copy the data from the store in the in-memory cache.
            supported_versions_cache.set_value(stored.clone());

            stored
        } else {
            return Ok(None);
        };

        // Spawn a task to refresh the cache if it has expired and we have a
        // valid access token.
        if value.has_expired() && self.auth_ctx().has_valid_access_token() {
            debug!("spawning task to refresh supported versions cache");

            let client = self.clone();
            self.task_monitor().spawn_finite_task("refresh supported versions cache", async move {
                if let Err(error) = client.refresh_supported_versions_cache(failsafe).await {
                    warn!("failed to refresh supported versions cache: {error}");
                }
            });
        }

        Ok(Some(value.into_data()))
    }

    /// Get the Matrix versions supported by the homeserver by fetching them
    /// from the server or the cache.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use ruma::api::MatrixVersion;
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    ///
    /// let server_versions = client.server_versions().await?;
    /// let supports_1_1 = server_versions.contains(&MatrixVersion::V1_1);
    /// println!("The homeserver supports Matrix 1.1: {supports_1_1:?}");
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn server_versions(&self) -> HttpResult<BTreeSet<MatrixVersion>> {
        Ok(self.supported_versions().await?.versions)
    }

    /// Get the unstable features supported by the homeserver by fetching them
    /// from the server or the cache.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::ruma::api::FeatureFlag;
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    ///
    /// let msc_x_feature = FeatureFlag::from("msc_x");
    /// let unstable_features = client.unstable_features().await?;
    /// let supports_msc_x = unstable_features.contains(&msc_x_feature);
    /// println!("The homeserver supports msc X: {supports_msc_x:?}");
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn unstable_features(&self) -> HttpResult<BTreeSet<FeatureFlag>> {
        Ok(self.supported_versions().await?.features)
    }

    /// Empty the supported versions and unstable features cache.
    ///
    /// Since the SDK caches the supported versions, it's possible to have a
    /// stale entry in the cache. This functions makes it possible to force
    /// reset it.
    pub async fn reset_supported_versions(&self) -> Result<()> {
        // Empty the in-memory cache.
        self.inner.caches.supported_versions.reset();

        // Empty the store cache.
        Ok(self.state_store().remove_kv_data(StateStoreDataKey::SupportedVersions).await?)
    }

    /// Get the well-known file of the homeserver from the cache.
    ///
    /// If the data in the cache has expired, this will trigger a background
    /// task to refresh it.
    async fn well_known_cached(
        &self,
    ) -> Result<CachedValue<Option<WellKnownResponse>>, StoreError> {
        let well_known_cache = &self.inner.caches.well_known;

        let value = if let CachedValue::Cached(cached) = well_known_cache.value() {
            cached
        } else if let Some(stored) = self
            .state_store()
            .get_kv_data(StateStoreDataKey::WellKnown)
            .await?
            .and_then(|value| value.into_well_known())
        {
            // Copy the data from the store into the in-memory cache.
            well_known_cache.set_value(stored.clone());

            stored
        } else {
            return Ok(CachedValue::NotSet);
        };

        // Spawn a task to refresh the cache if it has expired.
        if value.has_expired() {
            debug!("spawning task to refresh well-known cache");

            let client = self.clone();
            self.task_monitor().spawn_finite_task("refresh well-known cache", async move {
                client.refresh_well_known_cache().await;
            });
        }

        Ok(CachedValue::Cached(value.into_data()))
    }

    /// Refresh the well-known file of the homeserver in the cache.
    async fn refresh_well_known_cache(&self) -> Option<WellKnownResponse> {
        let well_known_cache = &self.inner.caches.well_known;

        let _well_known_guard = match well_known_cache.refresh_lock.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                // There is already a refresh in progress, wait for it to
                // finish.
                let guard = well_known_cache.refresh_lock.lock().await;

                // A refresh can't fail because we ignore failures, so there
                // shouldn't be an error in the refresh lock.

                // Reuse the data if it was cached and it hasn't expired.
                if let CachedValue::Cached(value) = well_known_cache.value()
                    && !value.has_expired()
                {
                    return value.into_data();
                }

                // The data wasn't cached or has expired, we need to make
                // another request.
                guard
            }
        };

        let well_known = TtlValue::new(self.fetch_client_well_known().await.map(Into::into));

        if let Err(err) = self
            .state_store()
            .set_kv_data(
                StateStoreDataKey::WellKnown,
                StateStoreDataValue::WellKnown(well_known.clone()),
            )
            .await
        {
            warn!("error when caching well-known: {err}");
        }

        well_known_cache.set_value(well_known.clone());

        well_known.into_data()
    }

    /// Whether this client is allowed to look up the homeserver's
    /// /.well-known/matrix/client file.
    fn well_known_lookup_disabled(&self) -> bool {
        *self.inner.well_known_lookup_disabled.read().unwrap()
    }

    /// Change whether this client is allowed to look up the homeserver's
    /// /.well-known/matrix/client file.
    pub fn disable_well_known_lookup(&self, disable: bool) {
        *self.inner.well_known_lookup_disabled.write().unwrap() = disable;
    }

    /// Get the well-known file of the homeserver by fetching it from the server
    /// or the cache.
    ///
    /// Always returns `None` if well-known discovery was disabled with
    /// [`ClientBuilder::disable_well_known_lookup`].
    async fn well_known(&self) -> Option<WellKnownResponse> {
        if self.well_known_lookup_disabled() {
            return None;
        }

        match self.well_known_cached().await {
            Ok(CachedValue::Cached(value)) => {
                return value;
            }
            Ok(CachedValue::NotSet) => {
                // The cache is empty, make a request.
            }
            Err(error) => {
                warn!("error when loading cached well-known: {error}");
                // Fallthrough to make a request.
            }
        }

        self.refresh_well_known_cache().await
    }

    /// Get information about the homeserver's advertised RTC transports by
    /// fetching the well-known file from the server or the cache.
    ///
    /// Returns an empty list if well-known discovery was disabled with
    /// [`ClientBuilder::disable_well_known_lookup`].
    #[deprecated = "Use `Client::discover_rtc_transports` instead"]
    pub async fn rtc_foci(&self) -> HttpResult<Vec<RtcTransport>> {
        self.well_known_rtc_transports().await
    }

    /// Get information about the homeserver's advertised RTC foci by fetching
    /// the well-known file from the server or the cache.
    ///
    /// This will be soon deprecated in favor of
    /// [`Client::discover_rtc_transports`], which fetches the RTC transports
    /// advertised by the homeserver through the authenticated
    /// `GET /_matrix/client/v1/rtc/transports` endpoint.
    ///
    /// Returns an empty list if well-known discovery was disabled with
    /// [`ClientBuilder::disable_well_known_lookup`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # #![allow(deprecated)]
    /// # use matrix_sdk::{Client, config::SyncSettings, ruma::api::client::rtc::RtcTransport};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// let rtc_foci = client.well_known_rtc_transports().await?;
    /// // Well-known foci may still use the legacy `livekit` transport type.
    /// let default_livekit_url = rtc_foci.iter().find_map(|focus| match focus {
    ///     RtcTransport::LiveKit(info) => Some(&info.url),
    ///     RtcTransport::LegacyLiveKit(info) => info.url.as_ref(),
    ///     _ => None,
    /// });
    /// if let Some(url) = default_livekit_url {
    ///     println!("Default LiveKit SFU URL: {url}");
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn well_known_rtc_transports(&self) -> HttpResult<Vec<RtcTransport>> {
        let well_known = self.well_known().await;

        Ok(well_known.map(|well_known| well_known.rtc_foci).unwrap_or_default())
    }

    /// Get the RTC transports advertised by the homeserver by fetching them
    /// from the server or the cache.
    ///
    /// The transports are discovered through the authenticated
    /// `GET /_matrix/client/v1/rtc/transports` endpoint
    /// ([MSC4143](https://github.com/matrix-org/matrix-spec-proposals/pull/4143)).
    async fn rtc_transports(&self) -> HttpResult<Option<Vec<RtcTransport>>> {
        match self.rtc_transports_cached() {
            CachedValue::Cached(value) => Ok(value),
            // The cache is empty, make a request.
            CachedValue::NotSet => self.refresh_rtc_transports_cache().await,
        }
    }

    /// Get the RTC transports advertised by the homeserver from the cache.
    ///
    /// Returns [`CachedValue::NotSet`] if nothing has been cached yet. If the
    /// cached data has expired, this triggers a background task to refresh it
    /// and returns the stale value.
    fn rtc_transports_cached(&self) -> CachedValue<Option<Vec<RtcTransport>>> {
        let cache = &self.inner.caches.rtc_transports;

        let CachedValue::Cached(value) = cache.value() else {
            return CachedValue::NotSet;
        };

        // Spawn a task to refresh the cache if it has expired and we have a
        // valid access token.
        if value.has_expired() && self.auth_ctx().has_valid_access_token() {
            debug!("spawning task to refresh RTC transports cache");

            let client = self.clone();
            self.task_monitor().spawn_finite_task("refresh RTC transports cache", async move {
                if let Err(error) = client.refresh_rtc_transports_cache().await {
                    warn!("failed to refresh RTC transports cache: {error}");
                }
            });
        }

        CachedValue::Cached(value.into_data())
    }

    /// Refresh the RTC transports advertised by the homeserver in the cache.
    async fn refresh_rtc_transports_cache(&self) -> HttpResult<Option<Vec<RtcTransport>>> {
        let cache = &self.inner.caches.rtc_transports;

        let mut refresh_guard = match cache.refresh_lock.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                // There is already a refresh in progress, wait for it to
                // finish.
                let guard = cache.refresh_lock.lock().await;

                if let Err(error) = guard.as_ref() {
                    // There was an error in the previous refresh, return it.
                    return Err(HttpError::Cached(error.clone()));
                }

                // Reuse the data if it was cached and it hasn't expired.
                if let CachedValue::Cached(value) = cache.value()
                    && !value.has_expired()
                {
                    return Ok(value.into_data());
                }

                // The data wasn't cached or has expired, we need to make
                // another request.
                guard
            }
        };

        match self.fetch_rtc_transports().await {
            Ok(result) => {
                *refresh_guard = Ok(());
                // Cache the result, even if it was a `None` (endpoint not
                // supported). This will self-heal after the normal TTL in case
                // the homeserver is upgraded.
                cache.set_value(TtlValue::new(result.clone()));
                Ok(result)
            }
            Err(error) => {
                let error = Arc::new(error);
                *refresh_guard = Err(error.clone());
                Err(HttpError::Cached(error))
            }
        }
    }

    /// Fetch the RTC transports advertised by the homeserver from the network,
    /// bypassing the cache. Returns `None` if unsupported.
    pub async fn fetch_rtc_transports(&self) -> HttpResult<Option<Vec<RtcTransport>>> {
        let supported_versions = self.supported_versions().await?;

        if transports::v1::Request::PATH_BUILDER.is_supported(&supported_versions) {
            match self
                .send(transports::v1::Request::new())
                .with_request_config(RequestConfig::short_retry())
                .await
            {
                Err(error) if error.is_endpoint_not_implemented() => {
                    // No support after all (maybe the `/versions` cache was
                    // stale); fall through to the unstable endpoint.
                }
                response => return Ok(Some(response?.transports)),
            }
        }

        debug!(
            "homeserver does not implement stable RTC transports endpoint, falling back to unstable"
        );
        if transports::msc4143::Request::PATH_BUILDER.is_supported(&supported_versions) {
            match self
                .send(transports::msc4143::Request::new())
                .with_request_config(RequestConfig::short_retry())
                .await
            {
                Err(error) if error.is_endpoint_not_implemented() => {
                    // No support after all; fall through.
                }
                response => return Ok(Some(response?.rtc_transports)),
            }
        }

        debug!("homeserver does not implement the RTC transports endpoint");
        // `None` is kept distinct from `Some(vec![])` (a homeserver that
        // advertises no transports) so callers can decide whether to fall back
        // to the well-known foci (see `Client::rtc_foci`).
        Ok(None)
    }

    /// Empty the RTC transports cache.
    ///
    /// Since the SDK caches the RTC transports, it's possible to have a stale
    /// entry in the cache. This function makes it possible to force reset it.
    pub fn reset_rtc_transports(&self) {
        self.inner.caches.rtc_transports.reset();
    }

    /// Discover the RTC transports advertised by the homeserver.
    ///
    /// The transports are first looked up through the authenticated
    /// `GET /_matrix/client/v1/rtc/transports` endpoint
    /// ([MSC4143](https://github.com/matrix-org/matrix-spec-proposals/pull/4143)).
    /// If the homeserver doesn't implement that endpoint, this falls back to
    /// the `m.rtc_foci` field of the well-known, see
    /// [`Client::well_known_rtc_transports`] — unless well-known discovery was
    /// disabled with [`ClientBuilder::disable_well_known_lookup`].
    ///
    /// Returns `None` if neither source could provide transports, which is kept
    /// distinct from `Some(vec![])`, i.e. a homeserver that advertises no
    /// transports at all.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::Client;
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let client = Client::new(homeserver).await?;
    /// for transport in client.discover_rtc_transports().await?.unwrap_or_default()
    /// {
    ///     println!("transport type: {}", transport.transport_type());
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn discover_rtc_transports(&self) -> HttpResult<Option<Vec<RtcTransport>>> {
        if let Some(transports) = self.rtc_transports().await? {
            return Ok(Some(transports));
        }

        // The homeserver doesn't implement the discovery endpoint or does not
        // expose any transports, fall back to the well-known foci. `well_known`
        // returns `None` when well-known discovery is disabled, which correctly
        // collapses into "nothing was discovered".
        Ok(self.well_known().await.map(|well_known| well_known.rtc_foci))
    }

    /// Obtain a token to authenticate with a LiveKit SFU, by calling the
    /// homeserver's `/rtc/livekit/get_token` endpoint
    ///
    /// # Arguments
    ///
    /// * `url` - The WebSocket URL of the LiveKit SFU to obtain a token for, as
    ///   advertised by a LiveKit [`RtcTransport`].
    /// * `room_id` - The room where the `m.rtc.member` event is present.
    /// * `slot_id` - The slot ID from the `m.rtc.member` event.
    /// * `member_id` - The `member.id` property of the user's own
    ///   `m.rtc.member` event.
    /// * `server_name` - The server name of the sender of the `m.rtc.member`
    ///   event that advertised the SFU. If `None`, the homeserver uses its own
    ///   server name.
    ///
    /// Homeservers that don't implement the endpoint respond with an
    /// `M_UNRECOGNIZED` error, which is returned as-is.
    pub async fn rtc_livekit_get_token(
        &self,
        url: String,
        room_id: OwnedRoomId,
        slot_id: String,
        member_id: String,
        server_name: Option<OwnedServerName>,
    ) -> HttpResult<get_token::v1::Response> {
        let request =
            assign!(get_token::v1::Request::new(url, room_id, slot_id, member_id), { server_name });
        self.send(request).await
    }

    /// Hand the delayed leave event of a MatrixRTC session over to the
    /// homeserver, by calling its `/rtc/livekit/delegate_delayed_leave`
    /// endpoint.
    ///
    /// The homeserver then takes care of keeping the delayed event alive
    /// while the user is connected to the LiveKit SFU, and lets it be sent
    /// once the user disconnects.
    ///
    /// # Arguments
    ///
    /// * `url` - The WebSocket URL of the LiveKit SFU that the user has
    ///   connected to.
    /// * `room_id` - The room where the `m.rtc.member` event is present.
    /// * `slot_id` - The slot ID from the `m.rtc.member` event.
    /// * `member_id` - The `member.id` property of the `m.rtc.member` event.
    /// * `delay_id` - The ID of the delayed `m.rtc.member` leave event to
    ///   delegate.
    ///
    /// The stable endpoint is used if the homeserver advertises the
    /// `org.matrix.msc4195.stable` feature, the unstable one otherwise.
    ///
    /// Homeservers that don't implement the endpoint respond with an
    /// `M_UNRECOGNIZED` error, which is returned as-is.
    pub async fn rtc_livekit_delegate_delayed_leave(
        &self,
        url: String,
        room_id: OwnedRoomId,
        slot_id: String,
        member_id: String,
        delay_id: String,
    ) -> HttpResult<delegate_delayed_leave::v1::Response> {
        let request =
            delegate_delayed_leave::v1::Request::new(url, room_id, slot_id, member_id, delay_id);
        self.send(request).await
    }

    /// Get information about the homeserver's advertised map tile server, if
    /// any, by fetching the well-known file from the server or the cache.
    ///
    /// Returns `None` if the homeserver has not advertised a tile server in its
    /// well-known, or if the well-known is otherwise unavailable — including
    /// when well-known discovery was disabled with
    /// [`ClientBuilder::disable_well_known_lookup`].
    pub async fn tile_server(&self) -> Option<TileServerInfo> {
        self.well_known().await.and_then(|well_known| well_known.tile_server).map(Into::into)
    }

    /// Empty the well-known cache.
    ///
    /// Since the SDK caches the well-known, it's possible to have a stale entry
    /// in the cache. This functions makes it possible to force reset it.
    pub async fn reset_well_known(&self) -> Result<()> {
        // Empty the in-memory caches.
        self.inner.caches.well_known.reset();

        // Empty the store cache.
        Ok(self.state_store().remove_kv_data(StateStoreDataKey::WellKnown).await?)
    }

    /// Check whether MSC 4028 is enabled on the homeserver.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// let msc4028_enabled =
    ///     client.can_homeserver_push_encrypted_event_to_device().await?;
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn can_homeserver_push_encrypted_event_to_device(&self) -> HttpResult<bool> {
        Ok(self.unstable_features().await?.contains(&FeatureFlag::from("org.matrix.msc4028")))
    }

    /// Check whether the homeserver supports sticky events.
    ///
    /// This is async and fallible as it may use the network to retrieve the
    /// server supported features, if they aren't cached already.
    #[cfg(feature = "unstable-msc4354")]
    pub async fn supports_sticky_events(&self) -> HttpResult<bool> {
        Ok(self.unstable_features().await?.contains(&FeatureFlag::from("org.matrix.msc4354")))
    }

    /// Update a delayed event that was previously scheduled with
    /// [`SendRawMessageLikeEvent::into_delayed`] or
    /// [`SendRawStateEvent::into_delayed`] ([MSC4140]).
    ///
    /// Depending on the `action` this cancels the delayed event, restarts its
    /// timeout, or sends it to the room right away.
    ///
    /// # Arguments
    ///
    /// * `delay_id` - The identifier of the delayed event, as returned by the
    ///   homeserver when the event was scheduled.
    ///
    /// * `action` - What to do with the delayed event.
    ///
    /// * `request_config` - The [`RequestConfig`] to use for this request, for
    ///   example to control retries. If `None`, the client's default request
    ///   config is used.
    ///
    /// [MSC4140]: https://github.com/matrix-org/matrix-spec-proposals/pull/4140
    /// [`SendRawMessageLikeEvent::into_delayed`]: crate::room::futures::SendRawMessageLikeEvent::into_delayed
    /// [`SendRawStateEvent::into_delayed`]: crate::room::futures::SendRawStateEvent::into_delayed
    #[instrument(skip_all)]
    pub async fn update_delayed_event(
        &self,
        delay_id: String,
        action: update_delayed_event::UpdateAction,
        request_config: Option<RequestConfig>,
    ) -> Result<update_delayed_event::msc4140_v2::Response> {
        let request = update_delayed_event::msc4140_v2::Request::new(delay_id, action);

        // Ruma declares this endpoint as not requiring authentication, but the
        // homeserver only lets the owner of the delayed event update it, so the
        // access token must be sent anyway.
        let request_config = request_config.unwrap_or_else(|| self.request_config()).force_auth();

        Ok(self.send(request).with_request_config(request_config).await?)
    }

    /// Get information of all our own devices.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// let response = client.devices().await?;
    ///
    /// for device in response.devices {
    ///     println!(
    ///         "Device: {} {}",
    ///         device.device_id,
    ///         device.display_name.as_deref().unwrap_or("")
    ///     );
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn devices(&self) -> HttpResult<get_devices::v3::Response> {
        let request = get_devices::v3::Request::new();

        self.send(request).await
    }

    /// Fetch the server's message retention policy configuration.
    ///
    /// Returns the server-level retention policy limits and any per-room
    /// overrides defined by the server, or `None` if the homeserver doesn't
    /// implement the endpoint.
    ///
    /// This always makes a request to the homeserver. On success, the
    /// response is stored in the client's cache and persisted in the state
    /// store, so it can be read with [`Self::retention_configuration`] and
    /// observed with [`Self::subscribe_to_retention_configuration`], even
    /// after a restart without connectivity.
    ///
    /// See
    /// [MSC1763](https://github.com/matrix-org/matrix-spec-proposals/pull/1763)
    /// for more info.
    pub async fn fetch_retention_configuration(
        &self,
    ) -> HttpResult<Option<get_retention_configuration::msc1763::Response>> {
        let response =
            match self.send(get_retention_configuration::msc1763::Request::default()).await {
                Ok(response) => response,
                Err(error) if error.is_endpoint_not_implemented() => return Ok(None),
                Err(error) => return Err(error),
            };
        let value = TtlValue::new(response.clone());

        if let Err(error) = self
            .state_store()
            .set_kv_data(
                StateStoreDataKey::RetentionConfiguration,
                StateStoreDataValue::RetentionConfiguration(value.clone().map(Into::into)),
            )
            .await
        {
            warn!("error when persisting the retention configuration: {error}");
        }

        self.inner.caches.retention_configuration.set(Some(value));

        Ok(Some(response))
    }

    /// Get the server's message retention policy configuration, from the cache
    /// if possible.
    ///
    /// If the cached value is missing or older than 6 hours, it is re-fetched
    /// from the homeserver with [`Self::fetch_retention_configuration`]. If
    /// that request fails (e.g. because there is no connectivity) and a stale
    /// value is cached, the stale value is returned instead. The only
    /// exception is when the homeserver doesn't implement the endpoint, in
    /// which case `None` is always returned.
    ///
    /// See
    /// [MSC1763](https://github.com/matrix-org/matrix-spec-proposals/pull/1763)
    /// for more info.
    pub async fn retention_configuration(
        &self,
    ) -> HttpResult<Option<get_retention_configuration::msc1763::Response>> {
        let cached = self.inner.caches.retention_configuration.get();

        if let Some(cached) = &cached
            && !cached.has_expired_after(RETENTION_CONFIGURATION_TTL)
        {
            return Ok(Some(cached.data().clone()));
        }

        match self.fetch_retention_configuration().await {
            Ok(response) => Ok(response),
            Err(error) => match cached {
                Some(cached) => {
                    warn!(
                        "failed to refresh the retention configuration, using the stale cached \
                         value: {error}"
                    );
                    Ok(Some(cached.into_data()))
                }
                None => Err(error),
            },
        }
    }

    /// Subscribe to changes of the cached server message retention policy
    /// configuration.
    ///
    /// The initial value is the one persisted in the state store, if any. It is
    /// `None` until it has been successfully fetched at least once with
    /// [`Self::fetch_retention_configuration`] (or
    /// [`Self::retention_configuration`]).
    ///
    /// See
    /// [MSC1763](https://github.com/matrix-org/matrix-spec-proposals/pull/1763)
    /// for more info.
    pub fn subscribe_to_retention_configuration(
        &self,
    ) -> Subscriber<Option<TtlValue<get_retention_configuration::msc1763::Response>>> {
        self.inner.caches.retention_configuration.subscribe()
    }

    /// Clears the current retention configuration value.
    #[cfg(test)]
    pub fn clear_retention_configuration(&self) {
        _ = self.inner.caches.retention_configuration.take();
    }

    /// Find the IDs of the non-state events in the event cache store that have
    /// expired according to the effective message retention policy of their
    /// room, as of `now`.
    ///
    /// This gets the up-to-date retention configuration from the cache, or, if
    /// missing or outdated, from the homeserver with
    /// [`Self::fetch_retention_configuration`]. If the homeserver doesn't
    /// implement MSC1763, nothing is expired and an empty map is returned.
    ///
    /// Then, for each known room, its effective retention policy is computed
    /// with [`Room::effective_retention_with_server_config`]. If it has a
    /// `max_lifetime`, every non-state event stored in the event cache whose
    /// `origin_server_ts` is strictly older than `now - max_lifetime` is
    /// considered expired. State events are never returned, since they're
    /// needed to compute the room state.
    ///
    /// See
    /// [MSC1763](https://github.com/matrix-org/matrix-spec-proposals/pull/1763)
    /// for more info.
    pub async fn find_expired_events(
        &self,
        now: MilliSecondsSinceUnixEpoch,
    ) -> Result<Vec<OwnedEventId>> {
        let config = match self.retention_configuration().await {
            Ok(Some(config)) => config,
            Ok(None) => {
                warn!(
                    "No server retention configuration found, effective configurations cannot be computed."
                );
                return Ok(Vec::new());
            }
            Err(error) if error.is_endpoint_not_implemented() => {
                debug!(
                    "The homeserver doesn't support MSC1763 retention policies, no events expire"
                );
                return Ok(Vec::new());
            }
            Err(error) => return Err(error.into()),
        };

        let store = match self.event_cache_store().lock().await? {
            MappedCrossProcessLockState::Clean(store)
            | MappedCrossProcessLockState::Dirty(store) => store,
        };

        let now_ms = u64::from(now.get());
        let mut expired_event_ids = Vec::new();

        for room in self.rooms() {
            let Some(max_lifetime) = room
                .effective_retention_with_server_config(&config)
                .and_then(|retention| retention.max_lifetime())
            else {
                // There is no max_lifetime so nothing to do for this room
                continue;
            };

            let max_lifetime_ms = u64::try_from(max_lifetime.as_millis()).unwrap_or(u64::MAX);
            let cutoff_ms = now_ms.saturating_sub(max_lifetime_ms);

            // State events are kept, since they're part of the room state: only
            // look for events without a `state_key`.
            let events = store
                .find_events_with_state_key_before_timestamp(room.room_id(), None, cutoff_ms)
                .await?;

            expired_event_ids
                .extend(events.iter().filter_map(|event| event.event_id().map(ToOwned::to_owned)));
        }

        Ok(expired_event_ids)
    }

    /// Delete the given devices from the server.
    ///
    /// # Arguments
    ///
    /// - `devices` - The list of devices that should be deleted from the
    ///   server.
    ///
    /// - `auth_data` - This request requires user interactive auth, the first
    ///   request needs to set this to `None` and will always fail with an
    ///   `UiaaResponse`. The response will contain information for the
    ///   interactive auth and the same request needs to be made but this time
    ///   with some `auth_data` provided.
    ///
    /// ```no_run
    /// # use matrix_sdk::{
    /// #    ruma::{api::client::uiaa, owned_device_id},
    /// #    Client, Error, config::SyncSettings,
    /// # };
    /// # use serde_json::json;
    /// # use url::Url;
    /// # use std::collections::BTreeMap;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// let devices = &[owned_device_id!("DEVICEID")];
    ///
    /// if let Err(e) = client.delete_devices(devices, None).await {
    ///     if let Some(info) = e.as_uiaa_response() {
    ///         let mut password = uiaa::Password::new(
    ///             uiaa::UserIdentifier::Matrix(uiaa::MatrixUserIdentifier::new(
    ///                 "example".to_owned(),
    ///             )),
    ///             "wordpass".to_owned(),
    ///         );
    ///         password.session = info.session.clone();
    ///
    ///         client
    ///             .delete_devices(
    ///                 devices,
    ///                 Some(uiaa::AuthData::Password(password)),
    ///             )
    ///             .await?;
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn delete_devices(
        &self,
        devices: &[OwnedDeviceId],
        auth_data: Option<uiaa::AuthData>,
    ) -> HttpResult<delete_devices::v3::Response> {
        let mut request = delete_devices::v3::Request::new(devices.to_owned());
        request.auth = auth_data;

        self.send(request).await
    }

    /// Change the display name of a device owned by the current user.
    ///
    /// Returns a `update_device::Response` which specifies the result of the
    /// operation.
    ///
    /// # Arguments
    ///
    /// - `device_id` - The ID of the device to change the display name of.
    /// - `display_name` - The new display name to set.
    pub async fn rename_device(
        &self,
        device_id: &DeviceId,
        display_name: &str,
    ) -> HttpResult<update_device::v3::Response> {
        let mut request = update_device::v3::Request::new(device_id.to_owned());
        request.display_name = Some(display_name.to_owned());

        self.send(request).await
    }

    /// Check whether a device with a specific ID exists on the server.
    ///
    /// Returns Ok(true) if the device exists, Ok(false) if the server responded
    /// with 404 and the underlying error otherwise.
    ///
    /// # Arguments
    ///
    /// - `device_id` - The ID of the device to query.
    pub async fn device_exists(&self, device_id: OwnedDeviceId) -> Result<bool> {
        let request = device::get_device::v3::Request::new(device_id);
        match self.send(request).await {
            Ok(_) => Ok(true),
            Err(err) => {
                if let Some(error) = err.as_client_api_error()
                    && error.status_code == 404
                {
                    Ok(false)
                } else {
                    Err(err.into())
                }
            }
        }
    }

    /// Synchronize the client's state with the latest state on the server.
    ///
    /// ## Syncing events
    ///
    /// Messages or any other type of event need to be periodically fetched from
    /// the server, this is achieved by sending a `/sync` request to the server.
    ///
    /// The first sync is sent out without a [`token`]. The response of the
    /// first sync will contain a [`next_batch`] field which should then be used
    /// in the subsequent sync calls as the [`token`]. This ensures that we
    /// don't receive the same events multiple times.
    ///
    /// ## Long polling
    ///
    /// A sync should in the usual case always be in flight. The
    /// [`SyncSettings`] have a [`timeout`] option, which controls how long the
    /// server will wait for new events before it will respond. The server will
    /// respond immediately if some new events arrive before the timeout has
    /// expired. If no changes arrive and the timeout expires an empty sync
    /// response will be sent to the client.
    ///
    /// This method of sending a request that may not receive a response
    /// immediately is called long polling.
    ///
    /// ## Filtering events
    ///
    /// The number or type of messages and events that the client should receive
    /// from the server can be altered using a [`Filter`].
    ///
    /// Filters can be non-trivial and, since they will be sent with every sync
    /// request, they may take up a bunch of unnecessary bandwidth.
    ///
    /// Luckily filters can be uploaded to the server and reused using an unique
    /// identifier, this can be achieved using the [`get_or_upload_filter()`]
    /// method.
    ///
    /// # Arguments
    ///
    /// - `sync_settings` - Settings for the sync call, this allows us to set
    /// various options to configure the sync:
    ///   - [`filter`] - To configure which events we receive and which get
    ///     [filtered] by the server
    ///   - [`timeout`] - To configure our [long polling] setup.
    ///   - [`token`] - To tell the server which events we already received and
    ///     where we wish to continue syncing.
    ///   - [`full_state`] - To tell the server that we wish to receive all
    ///     state events, regardless of our configured [`token`].
    ///   - [`set_presence`] - To override the presence state sent with this
    ///     classic `/sync` request. If this is not set, the request uses the
    ///     client-owned sync presence configured with [`Client::set_presence`],
    ///     which defaults to [`PresenceState::Online`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let username = "";
    /// # let password = "";
    /// use matrix_sdk::{
    ///     Client, config::SyncSettings,
    ///     ruma::events::room::message::OriginalSyncRoomMessageEvent,
    /// };
    ///
    /// let client = Client::new(homeserver).await?;
    /// client.matrix_auth().login_username(username, password).send().await?;
    ///
    /// // Sync once so we receive the client state and old messages.
    /// client.sync_once(SyncSettings::default()).await?;
    ///
    /// // Register our handler so we start responding once we receive a new
    /// // event.
    /// client.add_event_handler(|ev: OriginalSyncRoomMessageEvent| async move {
    ///     println!("Received event {}: {:?}", ev.sender, ev.content);
    /// });
    ///
    /// // Now keep on syncing forever. `sync()` will use the stored sync token
    /// // from our `sync_once()` call automatically.
    /// client.sync(SyncSettings::default()).await;
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// [`sync`]: #method.sync
    /// [`SyncSettings`]: crate::config::SyncSettings
    /// [`token`]: crate::config::SyncSettings#method.token
    /// [`timeout`]: crate::config::SyncSettings#method.timeout
    /// [`full_state`]: crate::config::SyncSettings#method.full_state
    /// [`set_presence`]: crate::config::SyncSettings::set_presence
    /// [`filter`]: crate::config::SyncSettings#method.filter
    /// [`Filter`]: ruma::api::client::sync::sync_events::v3::Filter
    /// [`next_batch`]: SyncResponse#structfield.next_batch
    /// [`get_or_upload_filter()`]: #method.get_or_upload_filter
    /// [long polling]: #long-polling
    /// [filtered]: #filtering-events
    #[instrument(skip(self))]
    pub async fn sync_once(
        &self,
        sync_settings: crate::config::SyncSettings,
    ) -> Result<SyncResponse> {
        // The sync might not return for quite a while due to the timeout. We'll
        // see if there's anything crypto related to send out before we sync,
        // i.e. if we closed our client after a sync but before the crypto
        // requests were sent out.
        //
        // This will mostly be a no-op.
        #[cfg(feature = "e2e-encryption")]
        if let Err(e) = self.send_outgoing_requests().await {
            error!(error = ?e, "Error while sending outgoing E2EE requests");
        }

        let token = match sync_settings.token {
            SyncToken::Specific(token) => Some(token),
            SyncToken::NoToken => None,
            SyncToken::ReusePrevious => self.sync_token().await,
        };

        let request = assign!(sync_events::v3::Request::new(), {
            filter: sync_settings.filter.map(|f| *f),
            since: token,
            full_state: sync_settings.full_state,
            set_presence: sync_settings.set_presence.unwrap_or_else(|| self.sync_presence()),
            timeout: sync_settings.timeout,
            use_state_after: true,
        });
        let mut request_config = self.request_config();
        if let Some(timeout) = sync_settings.timeout {
            let base_timeout = request_config.timeout.unwrap_or(Duration::from_secs(30));
            request_config.timeout = Some(base_timeout + timeout);
        }

        let response = self.send(request).with_request_config(request_config).await?;
        let next_batch = response.next_batch.clone();
        let response = self.process_sync(response).await?;

        #[cfg(feature = "e2e-encryption")]
        if let Err(e) = self.send_outgoing_requests().await {
            error!(error = ?e, "Error while sending outgoing E2EE requests");
        }

        self.inner.sync_beat.notify(usize::MAX);

        Ok(SyncResponse::new(next_batch, response))
    }

    /// Repeatedly synchronize the client state with the server.
    ///
    /// This method will only return on error, if cancellation is needed the
    /// method should be wrapped in a cancelable task or the
    /// [`Client::sync_with_callback`] method can be used or
    /// [`Client::sync_with_result_callback`] if you want to handle error cases
    /// in the loop, too.
    ///
    /// This method will internally call [`Client::sync_once`] in a loop.
    ///
    /// This method can be used with the [`Client::add_event_handler`] method to
    /// react to individual events. If you instead wish to handle events in a
    /// bulk manner the [`Client::sync_with_callback`],
    /// [`Client::sync_with_result_callback`] and [`Client::sync_stream`]
    /// methods can be used instead. Those methods repeatedly return the whole
    /// sync response.
    ///
    /// # Arguments
    ///
    /// - `sync_settings` - Settings for the sync call. _Note_ that those
    ///   settings will be only used for the first sync call. See the argument
    ///   docs for [`Client::sync_once`] for more info.
    ///
    /// # Return
    ///
    /// The sync runs until an error occurs, returning with `Err(Error)`. It is
    /// up to the user of the API to check the error and decide whether the sync
    /// should continue or not.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let username = "";
    /// # let password = "";
    /// use matrix_sdk::{
    ///     Client, config::SyncSettings,
    ///     ruma::events::room::message::OriginalSyncRoomMessageEvent,
    /// };
    ///
    /// let client = Client::new(homeserver).await?;
    /// client.matrix_auth().login_username(&username, &password).send().await?;
    ///
    /// // Register our handler so we start responding once we receive a new
    /// // event.
    /// client.add_event_handler(|ev: OriginalSyncRoomMessageEvent| async move {
    ///     println!("Received event {}: {:?}", ev.sender, ev.content);
    /// });
    ///
    /// // Now keep on syncing forever. `sync()` will use the latest sync token
    /// // automatically.
    /// client.sync(SyncSettings::default()).await?;
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// [argument docs]: #method.sync_once
    /// [`sync_with_callback`]: #method.sync_with_callback
    pub async fn sync(&self, sync_settings: crate::config::SyncSettings) -> Result<(), Error> {
        self.sync_with_callback(sync_settings, |_| async { LoopCtrl::Continue }).await
    }

    /// Repeatedly call sync to synchronize the client state with the server.
    ///
    /// # Arguments
    ///
    /// - `sync_settings` - Settings for the sync call. _Note_ that those
    ///   settings will be only used for the first sync call. See the argument
    ///   docs for [`Client::sync_once`] for more info.
    ///
    /// - `callback` - A callback that will be called every time a successful
    ///   response has been fetched from the server. The callback must return a
    ///   boolean which signalizes if the method should stop syncing. If the
    ///   callback returns `LoopCtrl::Continue` the sync will continue, if the
    ///   callback returns `LoopCtrl::Break` the sync will be stopped.
    ///
    /// # Return
    ///
    /// The sync runs until an error occurs or the callback indicates that the
    /// Loop should stop. If the callback asked for a regular stop, the result
    /// will be `Ok(())` otherwise the `Err(Error)` is returned.
    ///
    /// # Examples
    ///
    /// The following example demonstrates how to sync forever while sending all
    /// the interesting events through a mpsc channel to another thread e.g. a
    /// UI thread.
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # use matrix_sdk::{Client, config::SyncSettings, LoopCtrl};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080").unwrap();
    /// # let mut client = Client::new(homeserver).await.unwrap();
    ///
    /// use tokio::sync::mpsc::channel;
    ///
    /// let (tx, rx) = channel(100);
    ///
    /// let sync_channel = &tx;
    /// let sync_settings = SyncSettings::new()
    ///     .timeout(Duration::from_secs(30));
    ///
    /// client
    ///     .sync_with_callback(sync_settings, |response| async move {
    ///         let channel = sync_channel;
    ///         for (room_id, room) in response.rooms.joined {
    ///             for event in room.timeline.events {
    ///                 channel.send(event).await.unwrap();
    ///             }
    ///         }
    ///
    ///         LoopCtrl::Continue
    ///     })
    ///     .await;
    /// };
    /// ```
    #[instrument(skip_all)]
    pub async fn sync_with_callback<C>(
        &self,
        sync_settings: crate::config::SyncSettings,
        callback: impl Fn(SyncResponse) -> C,
    ) -> Result<(), Error>
    where
        C: Future<Output = LoopCtrl>,
    {
        self.sync_with_result_callback(sync_settings, |result| async {
            Ok(callback(result?).await)
        })
        .await
    }

    /// Repeatedly call sync to synchronize the client state with the server.
    ///
    /// # Arguments
    ///
    /// - `sync_settings` - Settings for the sync call. _Note_ that those
    ///   settings will be only used for the first sync call. See the argument
    ///   docs for [`Client::sync_once`] for more info.
    ///
    /// - `callback` - A callback that will be called every time after a
    ///   response has been received, failure or not. The callback returns a
    ///   `Result<LoopCtrl, Error>`, too. When returning
    ///   `Ok(LoopCtrl::Continue)` the sync will continue, if the callback
    ///   returns `Ok(LoopCtrl::Break)` the sync will be stopped and the
    ///   function returns `Ok(())`. In case the callback can't handle the
    ///   `Error` or has a different malfunction, it can return an `Err(Error)`,
    ///   which results in the sync ending and the `Err(Error)` being returned.
    ///
    /// # Return
    ///
    /// The sync runs until an error occurs that the callback can't handle or
    /// the callback indicates that the Loop should stop. If the callback asked
    /// for a regular stop, the result will be `Ok(())` otherwise the
    /// `Err(Error)` is returned.
    ///
    /// _Note_: Lower-level configuration (e.g. for retries) are not changed by
    /// this, and are handled first without sending the result to the callback.
    /// Only after they have exceeded is the `Result` handed to the callback.
    ///
    /// # Examples
    ///
    /// The following example demonstrates how to sync forever while sending all
    /// the interesting events through a mpsc channel to another thread e.g. a
    /// UI thread.
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # use matrix_sdk::{Client, config::SyncSettings, LoopCtrl};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080").unwrap();
    /// # let mut client = Client::new(homeserver).await.unwrap();
    /// #
    /// use tokio::sync::mpsc::channel;
    ///
    /// let (tx, rx) = channel(100);
    ///
    /// let sync_channel = &tx;
    /// let sync_settings = SyncSettings::new()
    ///     .timeout(Duration::from_secs(30));
    ///
    /// client
    ///     .sync_with_result_callback(sync_settings, |response| async move {
    ///         let channel = sync_channel;
    ///         let sync_response = response?;
    ///         for (room_id, room) in sync_response.rooms.joined {
    ///              for event in room.timeline.events {
    ///                  channel.send(event).await.unwrap();
    ///               }
    ///         }
    ///
    ///         Ok(LoopCtrl::Continue)
    ///     })
    ///     .await;
    /// };
    /// ```
    #[instrument(skip(self, callback))]
    pub async fn sync_with_result_callback<C>(
        &self,
        sync_settings: crate::config::SyncSettings,
        callback: impl Fn(Result<SyncResponse, Error>) -> C,
    ) -> Result<(), Error>
    where
        C: Future<Output = Result<LoopCtrl, Error>>,
    {
        let mut sync_stream = Box::pin(self.sync_stream(sync_settings).await);

        while let Some(result) = sync_stream.next().await {
            trace!("Running callback");
            if callback(result).await? == LoopCtrl::Break {
                trace!("Callback told us to stop");
                break;
            }
            trace!("Done running callback");
        }

        Ok(())
    }

    /// Repeatedly synchronize the client state with the server.
    /// This method will internally call [`Client::sync_once`] in a loop and is
    /// equivalent to the [`Client::sync`] method but the responses are provided
    /// as an async stream.
    ///
    /// # Arguments
    ///
    /// - `sync_settings` - Settings for the sync call. _Note_ that those
    ///   settings will be only used for the first sync call. See the argument
    ///   docs for [`Client::sync_once`] for more info.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let username = "";
    /// # let password = "";
    /// use futures_util::StreamExt;
    /// use matrix_sdk::{Client, config::SyncSettings};
    ///
    /// let client = Client::new(homeserver).await?;
    /// client.matrix_auth().login_username(&username, &password).send().await?;
    ///
    /// let mut sync_stream =
    ///     Box::pin(client.sync_stream(SyncSettings::default()).await);
    ///
    /// while let Some(Ok(response)) = sync_stream.next().await {
    ///     for room in response.rooms.joined.values() {
    ///         for e in &room.timeline.events {
    ///             if let Ok(event) = e.raw().deserialize() {
    ///                 println!("Received event {:?}", event);
    ///             }
    ///         }
    ///     }
    /// }
    ///
    /// # anyhow::Ok(()) };
    /// ```
    #[allow(unknown_lints, clippy::let_with_type_underscore)] // triggered by instrument macro
    #[instrument(skip(self))]
    pub async fn sync_stream(
        &self,
        mut sync_settings: crate::config::SyncSettings,
    ) -> impl Stream<Item = Result<SyncResponse>> + '_ {
        let mut is_first_sync = true;
        let mut timeout = None;
        let mut last_sync_time: Option<Instant> = None;

        let parent_span = Span::current();

        async_stream::stream!({
            loop {
                trace!("Syncing");

                if sync_settings.ignore_timeout_on_first_sync {
                    if is_first_sync {
                        timeout = sync_settings.timeout.take();
                    } else if sync_settings.timeout.is_none() && timeout.is_some() {
                        sync_settings.timeout = timeout.take();
                    }

                    is_first_sync = false;
                }

                yield self
                    .sync_loop_helper(&mut sync_settings)
                    .instrument(parent_span.clone())
                    .await;

                if sync_settings.throttle_sync_loop {
                    Client::delay_sync(&mut last_sync_time).await
                }
            }
        })
    }

    /// Changed for Dirac: takes the room's lock of
    /// `ClientLocks::room_encryption_ready_locks`.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) async fn room_encryption_ready_lock(
        &self,
        room_id: &RoomId,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self
            .locks()
            .room_encryption_ready_locks
            .lock()
            .unwrap()
            .entry(room_id.to_owned())
            .or_default()
            .clone();
        lock.lock_owned().await
    }

    /// Get the current, if any, sync token of the client. This will be None if
    /// the client didn't sync at least once.
    pub(crate) async fn sync_token(&self) -> Option<String> {
        self.inner.base_client.sync_token().await
    }

    /// Wait until the next sync has been processed by the [`Client`].
    ///
    /// This will block until the [`Client`] has processed a sync response. This
    /// works both for the sync v2 and the simplified sliding sync.
    ///
    /// Note this isn't concerned whether the sync was done by a specific
    /// high-level sync service (like the encryption service or the sliding
    /// sync service), but about low-level sync connections: for such
    /// services, it will wait until *any* sync has completed.
    pub async fn wait_for_sync(&self) {
        self.inner.sync_beat.listen().await;
    }

    /// Gets information about the owner of a given access token.
    pub async fn whoami(&self) -> HttpResult<whoami::v3::Response> {
        let request = whoami::v3::Request::new();
        self.send(request).await
    }

    /// Subscribes a new receiver to client SessionChange broadcasts.
    pub fn subscribe_to_session_changes(&self) -> broadcast::Receiver<SessionChange> {
        let broadcast = &self.auth_ctx().session_change_sender;
        broadcast.subscribe()
    }

    /// Sets the save/restore session callbacks.
    ///
    /// This is another mechanism to get synchronous updates to session tokens,
    /// while [`Self::subscribe_to_session_changes`] provides an async update.
    pub fn set_session_callbacks(
        &self,
        reload_session_callback: Box<ReloadSessionCallback>,
        save_session_callback: Box<SaveSessionCallback>,
    ) -> Result<()> {
        self.inner
            .auth_ctx
            .reload_session_callback
            .set(reload_session_callback)
            .map_err(|_| Error::MultipleSessionCallbacks)?;

        self.inner
            .auth_ctx
            .save_session_callback
            .set(save_session_callback)
            .map_err(|_| Error::MultipleSessionCallbacks)?;

        Ok(())
    }

    /// Changed for Dirac: sets where a refreshed pair of tokens is stored
    /// before the client takes it up. A refresh whose new pair cannot be
    /// stored fails, and the new pair is not used. Set once.
    pub fn set_refreshed_tokens_store(
        &self,
        store: Box<crate::authentication::StoreRefreshedTokens>,
    ) -> Result<()> {
        self.inner
            .auth_ctx
            .store_refreshed_tokens
            .set(store)
            .map_err(|_| Error::MultipleSessionCallbacks)
    }

    /// Keeps token renewals alive until the new pair has been stored.
    /// The caller closes the gate before handing the session to another worker.
    pub fn set_refresh_gate(&self, gate: crate::authentication::RefreshGate) -> Result<()> {
        self.inner.auth_ctx.refresh_gate.set(gate).map_err(|_| Error::MultipleSessionCallbacks)
    }

    /// Changed for Dirac: ends the session also where the homeserver refuses
    /// the refresh token with a 403 and `M_FORBIDDEN` and calls the access
    /// token expired, if it does so again at least this long after the first
    /// time, and no refresh in between came to anything else. Until this is
    /// set, such a session is kept however long it lasts. Only the first call
    /// counts.
    pub fn set_refused_refresh_patience(&self, patience: Duration) {
        let _ = self.inner.auth_ctx.refused_refresh.patience.set(patience);
    }

    /// Changed for Dirac: the session was found to be valid without a
    /// refresh: one refused from now on counts as the first, see
    /// [`Client::set_refused_refresh_patience`].
    pub fn forget_refused_refresh(&self) {
        self.inner.auth_ctx.refused_refresh.no_more();
    }

    /// Changed for Dirac: the failed refresh whose rejection of the session
    /// was published last, as fixed fields only (never the homeserver's
    /// words, which may quote anything), for diagnostics.
    pub fn published_refresh_rejection(&self) -> Option<RefreshRejection> {
        let published = self.inner.auth_ctx.published_rejection.lock().unwrap();
        let error = published.as_ref()?;
        let answer = self.inner.auth_ctx.observed_refresh_rejection.lock().unwrap();
        let answer = answer
            .as_ref()
            .filter(|(result, _)| result.is_same_refresh(error))
            .map(|(_, answer)| *answer);
        let mut rejection =
            RefreshRejection { status: None, unknown_token: false, soft_logout: false, answer };
        if let RefreshTokenError::MatrixAuth(http) = error {
            rejection.status = http.as_client_api_error().map(|e| e.status_code.as_u16());
            if let Some(ErrorKind::UnknownToken(data)) = http.client_api_error_kind() {
                rejection.unknown_token = true;
                rejection.soft_logout = data.soft_logout;
            }
        }
        Some(rejection)
    }

    /// Get the notification settings of the current owner of the client.
    pub async fn notification_settings(&self) -> NotificationSettings {
        let ruleset = self.account().push_rules().await.unwrap_or_else(|_| Ruleset::new());
        NotificationSettings::new(self.clone(), ruleset)
    }

    /// Create a new specialized `Client` that can process notifications.
    ///
    /// See [`CrossProcessLock::new`] to learn more about
    /// `cross_process_lock_config`.
    ///
    /// [`CrossProcessLock::new`]: matrix_sdk_common::cross_process_lock::CrossProcessLock::new
    pub async fn notification_client(
        &self,
        cross_process_lock_config: CrossProcessLockConfig,
    ) -> Result<Client> {
        let client = Client {
            inner: ClientInner::new(
                self.inner.auth_ctx.clone(),
                self.server(),
                self.homeserver(),
                self.sliding_sync_version(),
                self.inner.sync_presence.clone(),
                self.inner.sync_presence_changed.clone(),
                self.inner.http_client.clone(),
                self.inner
                    .base_client
                    .clone_with_in_memory_state_store(cross_process_lock_config.clone(), false)
                    .await?,
                self.inner.caches.supported_versions.value(),
                self.inner.caches.well_known.value(),
                self.inner.caches.retention_configuration.get(),
                self.inner.respect_login_well_known,
                self.well_known_lookup_disabled(),
                false,
                // We don't need the `EventCache` in a notification client.
                false,
                self.inner.send_queue_data.clone(),
                #[cfg(feature = "e2e-encryption")]
                self.inner.e2ee.encryption_settings,
                #[cfg(feature = "e2e-encryption")]
                self.inner.enable_share_history_on_invite,
                cross_process_lock_config,
                #[cfg(feature = "experimental-search")]
                self.inner.search_index.clone(),
                self.inner.thread_subscription_catchup.clone(),
                (*self.inner.media_fetcher.read().await).clone(),
            )
            .await,
        };

        Ok(client)
    }

    /// Changed for Dirac: leaves the connections to the homeserver for new
    /// ones ([`ClientBuilder::renew_http_clients_with`]) and sends the sync requests under
    /// way again at once, over new ones, to be answered without a long poll.
    ///
    /// For when the connection may have died without a word: the device slept
    /// or changed networks, or a request got no answer. An answer under way
    /// is not lost: the homeserver gives it again.
    pub fn renew_sync(&self) {
        self.renew_sync_after_change(false);
    }

    /// Changed for Dirac: [`Self::renew_sync`] for when the device has no
    /// network anymore, for what is under way to fail at once rather than when
    /// its dead connections are found out. To be followed by
    /// [`Self::renew_sync`] once there is one: the two are one change of the
    /// network.
    pub fn leave_lost_network(&self) {
        self.renew_sync_after_change(true);
    }

    fn renew_sync_after_change(&self, lost: bool) {
        self.inner.sync_renewed.send_modify(|renewed| {
            let moved = !renewed.left;
            let left = self.inner.http_client.renew_connections(moved);
            renewed.asked += 1;
            renewed.lost = lost;
            renewed.left = lost && (renewed.left || left);
        });
    }

    /// Changed for Dirac: [`Self::renew_sync`] for a sync request that got no
    /// answer: another one under way that already asks for an answer at once
    /// is left alone.
    pub(crate) fn renew_sync_after_silence(&self) {
        self.inner.http_client.renew_connections(false);
        self.inner.sync_renewed.send_modify(|renewed| renewed.silent += 1);
    }

    /// Changed for Dirac: whether someone uses the app. Once someone does
    /// again, the long polls under way are sent anew, to be answered at once:
    /// that shows soon whether the connection still works, and costs one small
    /// request a loop each time someone comes back. The polls are no shorter
    /// meanwhile: a connection that dies is found by its pings, which are no
    /// requests, and an answer that got lost by the time it was due.
    ///
    /// A loop that waits before it asks a homeserver that gave no answer again
    /// asks at once. In a browser that is all that happens: its page asks for
    /// the long polls to be left itself ([`Self::renew_sync`]).
    pub fn set_sync_attended(&self, attended: bool) {
        let before = self.inner.sync_attended.swap(attended, std::sync::atomic::Ordering::SeqCst);
        if attended && !before {
            self.inner.sync_renewed.send_modify(|renewed| renewed.attended += 1);
        }
    }

    /// Changed for Dirac: whether the app can be seen, used or not. A
    /// homeserver that is away is asked more often then whether it is back,
    /// and at once when the app comes into view.
    pub fn set_sync_in_view(&self, in_view: bool) {
        let before = self.inner.sync_in_view.swap(in_view, std::sync::atomic::Ordering::SeqCst);
        if in_view && !before {
            self.want_sync();
        }
    }

    /// Changed for Dirac: whether the app can be seen
    /// ([`Self::set_sync_in_view`]).
    pub fn sync_in_view(&self) -> bool {
        self.inner.sync_in_view.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Changed for Dirac: a homeserver that did not answer and is left alone
    /// for a while is asked now, once: someone waits for it, having sent
    /// something for one. Costs nothing while the syncs run.
    pub fn want_sync(&self) {
        self.inner.sync_renewed.send_modify(|renewed| renewed.wanted += 1);
    }

    /// Changed for Dirac: resolves the next time the syncs are wanted
    /// ([`Self::want_sync`]), counting from the call.
    pub fn next_sync_want(&self) -> impl Future<Output = ()> + SendOutsideWasm + 'static {
        let mut renewed = self.inner.sync_renewed.subscribe();
        let wanted = renewed.borrow_and_update().wanted;
        async move {
            while renewed.changed().await.is_ok() {
                if renewed.borrow_and_update().wanted != wanted {
                    return;
                }
            }
            std::future::pending::<()>().await;
        }
    }

    /// Changed for Dirac: resolves the next time the syncs are asked to leave
    /// their connections ([`Self::renew_sync`]), or someone comes back to the
    /// app ([`Self::set_sync_attended`]), counting from the call.
    pub fn next_sync_renewal(&self) -> impl Future<Output = ()> + SendOutsideWasm + 'static {
        let mut renewed = self.inner.sync_renewed.subscribe();
        let SyncRenewed { asked, attended, .. } = *renewed.borrow_and_update();
        async move {
            while renewed.changed().await.is_ok() {
                let now = *renewed.borrow_and_update();
                if now.asked != asked || now.attended != attended {
                    return;
                }
            }
            std::future::pending::<()>().await;
        }
    }

    /// Resolves once the next sync response has been received and
    /// processed, counting from the call: any response, of the classic sync
    /// or of any sliding sync connection, also one that carries nothing; a
    /// failed request does not. It says that this device heard from the
    /// homeserver again, not that a particular room has caught up.
    ///
    /// Changed for Dirac: for what must wait until this device is in touch
    /// with the homeserver again after being offline.
    pub fn next_sync_response(&self) -> impl Future<Output = ()> + Send + 'static {
        self.inner.sync_beat.listen()
    }

    /// The [`EventCache`] instance for this [`Client`].
    pub fn event_cache(&self) -> Option<&EventCache> {
        self.inner.event_cache.get()
    }

    /// The [`LatestEvents`] instance for this [`Client`], if the [`EventCache`]
    /// is enabled.
    pub async fn latest_events(&self) -> Option<&LatestEvents> {
        if let Some(event_cache) = self.event_cache() {
            Some(
                self.inner
                    .latest_events
                    .get_or_init(|| async {
                        LatestEvents::new(
                            self.downgrade(),
                            event_cache.clone(),
                            SendQueue::new(self.clone()),
                            self.room_info_notable_update_receiver(),
                        )
                    })
                    .await,
            )
        } else {
            None
        }
    }

    /// Waits until an at least partially synced room is received, and returns
    /// it.
    ///
    /// **Note: this function will loop endlessly until either it finds the room
    /// or an externally set timeout happens.**
    pub async fn await_room_remote_echo(&self, room_id: &RoomId) -> Room {
        loop {
            if let Some(room) = self.get_room(room_id) {
                if room.is_state_partially_or_fully_synced() {
                    debug!("Found just created room!");
                    return room;
                }
                debug!("Room wasn't partially synced, waiting for sync beat to try again");
            } else {
                debug!("Room wasn't found, waiting for sync beat to try again");
            }
            self.inner.sync_beat.listen().await;
        }
    }

    /// Knock on a room given its `room_id_or_alias` to ask for permission to
    /// join it.
    pub async fn knock(
        &self,
        room_id_or_alias: OwnedRoomOrAliasId,
        reason: Option<String>,
        server_names: Vec<OwnedServerName>,
    ) -> Result<Room> {
        let request =
            assign!(knock_room::v3::Request::new(room_id_or_alias), { reason, via: server_names });
        let ticket = self.own_membership_ticket();
        let response = self.send(request).await?;
        let base_room =
            self.inner.base_client.room_knocked_since(&response.room_id, Some(ticket)).await?;
        Ok(Room::new(self.clone(), base_room))
    }

    /// Checks whether the provided `user_id` belongs to an ignored user.
    pub async fn is_user_ignored(&self, user_id: &UserId) -> bool {
        self.base_client().is_user_ignored(user_id).await
    }

    /// Reports a user to the homeserver admins.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The ID of the user being reported.
    /// - `reason` - The reason for the user being reported (can be blank).
    ///
    /// # Errors
    ///
    /// Returns an error if the user is not found.
    pub async fn report_user(
        &self,
        user_id: &UserId,
        reason: String,
    ) -> Result<report_user::v3::Response> {
        let request = report_user::v3::Request::new(user_id.to_owned(), reason);
        Ok(self.send(request).await?)
    }

    /// Gets the rooms the current user shares with another user.
    ///
    /// Sends a request to `/_matrix/client/v1/mutual_rooms`. The homeserver
    /// may split the list into batches: pass the `next_batch` of a response as
    /// `from` to get the next one.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The ID of the other user.
    /// - `from` - The `next_batch` token of a previous response, or `None` for
    ///   the first batch.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails. If the homeserver supports
    /// neither Matrix 1.19 nor the stable MSC2666 feature, it returns an error
    /// without sending the request.
    pub async fn get_mutual_rooms(
        &self,
        user_id: &UserId,
        from: Option<&str>,
    ) -> Result<get_mutual_rooms::v1::Response> {
        let request = assign!(get_mutual_rooms::v1::Request::new(user_id.to_owned()), {
            from: from.map(ToOwned::to_owned),
        });
        Ok(self.send(request).await?)
    }

    /// Gets the `max_upload_size` value from the homeserver, getting either a
    /// cached value or with a `/_matrix/client/v1/media/config` request if it's
    /// missing.
    ///
    /// Check [the specification for more info][spec].
    ///
    /// [spec]: https://spec.matrix.org/v1.14/client-server-api/#get_matrixclientv1mediaconfig
    pub async fn load_or_fetch_max_upload_size(&self) -> Result<UInt> {
        let max_upload_size_lock = self.inner.server_max_upload_size.lock().await;
        if let Some(data) = max_upload_size_lock.get() {
            return Ok(data.to_owned());
        }

        // Use the authenticated endpoint when the server supports it.
        let supported_versions = self.supported_versions().await?;
        let use_auth = authenticated_media::get_media_config::v1::Request::PATH_BUILDER
            .is_supported(&supported_versions);

        let upload_size = if use_auth {
            self.send(authenticated_media::get_media_config::v1::Request::default())
                .await?
                .upload_size
        } else {
            #[allow(deprecated)]
            self.send(media::get_media_config::v3::Request::default()).await?.upload_size
        };

        let Some(upload_size) = upload_size else {
            return Err(Error::Media(MediaError::FetchMaxUploadSizeFailed(
                "the homeserver does not advertise `m.upload.size`".to_owned(),
            )));
        };

        match max_upload_size_lock.set(upload_size) {
            Ok(_) => Ok(upload_size),
            Err(error) => {
                Err(Error::Media(MediaError::FetchMaxUploadSizeFailed(error.to_string())))
            }
        }
    }

    /// The settings to use for decrypting events.
    #[cfg(feature = "e2e-encryption")]
    pub fn decryption_settings(&self) -> &DecryptionSettings {
        &self.base_client().decryption_settings
    }

    /// Returns the [`SearchIndex`] for this [`Client`].
    #[cfg(feature = "experimental-search")]
    pub fn search_index(&self) -> &SearchIndex {
        &self.inner.search_index
    }

    /// Whether the client is configured to take thread subscriptions (MSC4306
    /// and MSC4308) into account, and the server enabled the experimental
    /// feature flag for it.
    ///
    /// This may cause filtering out of thread subscriptions, and loading the
    /// thread subscriptions via the sliding sync extension, when the room list
    /// service is being used.
    ///
    /// This is async and fallible as it may use the network to retrieve the
    /// server supported features, if they aren't cached already.
    pub async fn enabled_thread_subscriptions(&self) -> Result<bool> {
        // Check if the client is configured to support thread subscriptions
        // first.
        match self.base_client().threading_support {
            ThreadingSupport::Enabled { with_subscriptions: false }
            | ThreadingSupport::Disabled => return Ok(false),
            ThreadingSupport::Enabled { with_subscriptions: true } => {}
        }

        // Now, let's check that the server supports it.
        let server_enabled = self
            .supported_versions()
            .await?
            .features
            .contains(&FeatureFlag::from("org.matrix.msc4306"));

        Ok(server_enabled)
    }

    /// Whether global user profiles are included in the sync response.
    ///
    /// Requires
    /// [MSC4262](https://github.com/matrix-org/matrix-spec-proposals/pull/4262)
    /// for sliding sync. Not implemented for sync v2.
    pub async fn is_global_profile_sync_enabled(&self) -> Result<bool> {
        if matches!(self.sliding_sync_version(), SlidingSyncVersion::None) {
            return Ok(false);
        }

        Ok(self
            .supported_versions()
            .await?
            .features
            .contains(&FeatureFlag::from("org.matrix.msc4262")))
    }

    /// Fetch thread subscriptions changes between `from` and up to `to`.
    ///
    /// The `limit` optional parameter can be used to limit the number of
    /// entries in a response. It can also be overridden by the server, if it's
    /// deemed too large.
    pub async fn fetch_thread_subscriptions(
        &self,
        from: Option<String>,
        to: Option<String>,
        limit: Option<UInt>,
    ) -> Result<get_thread_subscriptions_changes::msc4308::Response> {
        let request = assign!(get_thread_subscriptions_changes::msc4308::Request::new(), {
            from,
            to,
            limit,
        });
        Ok(self.send(request).await?)
    }

    pub(crate) fn thread_subscription_catchup(&self) -> &ThreadSubscriptionCatchup {
        self.inner.thread_subscription_catchup.get().unwrap()
    }

    #[cfg(feature = "unstable-msc4536")]
    pub(crate) fn global_profile_fetcher(&self) -> &GlobalProfileFetcher {
        self.inner.global_profile_fetcher.get_or_init(|| GlobalProfileFetcher::new(self))
    }

    /// Pause the client for background suspension.
    ///
    /// This method:
    ///
    /// 1. Disables all send queues (prevents new message sends).
    /// 2. Pauses all database stores, waiting for in-flight operations and
    ///    releasing all connections and file locks.
    ///
    /// Call [`Client::resume()`] when the app returns to the foreground.
    ///
    /// # iOS
    ///
    /// Call this before the app is suspended to avoid `0xdead10cc` kills.
    /// Typically called from
    /// [`applicationDidEnterBackground`](https://developer.apple.com/documentation/uikit/uiapplicationdelegate/applicationdidenterbackground(_:))
    /// or an equivalent SwiftUI lifecycle event, _after_ stopping the
    /// `matrix_sdk_ui::sync_service::SyncService`.
    pub async fn pause(&self) -> Result<()> {
        info!("Client::pause — releasing database resources");

        // Disable send queues so no new sends hit the stores.
        self.send_queue().set_enabled(false).await;

        // Close all stores (waits for in-flight ops, closes connections).
        self.base_client().close_stores().await?;

        info!("Client::pause — complete, all database connections released");
        Ok(())
    }

    /// Resume the client after a [`Client::pause()`].
    ///
    /// Re-acquires store resources and re-enables send queues.
    ///
    /// If your app stopped the `matrix_sdk_ui::sync_service::SyncService`
    /// before pausing, restart it separately as appropriate for your app
    /// lifecycle.
    pub async fn resume(&self) -> Result<()> {
        info!("Client::resume — re-acquiring database resources");

        // Reopen stores (creates new connection pools).
        self.base_client().reopen_stores().await?;

        // Re-enable send queues.
        self.send_queue().set_enabled(true).await;

        info!("Client::resume — complete");
        Ok(())
    }

    /// Perform database optimizations if any are available, i.e. vacuuming in
    /// SQLite.
    ///
    /// **Warning:** this was added to check if SQLite fragmentation was the
    /// source of performance issues, **DO NOT use in production**.
    #[doc(hidden)]
    pub async fn optimize_stores(&self) -> Result<()> {
        trace!("Optimizing state store...");
        self.state_store().optimize().await?;

        trace!("Optimizing event cache store...");
        if let Some(clean_lock) = self.event_cache_store().lock().await?.as_clean() {
            clean_lock.optimize().await?;
        }

        trace!("Optimizing media store...");
        self.media_store().lock().await?.optimize().await?;

        Ok(())
    }

    /// Returns the sizes of the existing stores, if known.
    pub async fn get_store_sizes(&self) -> Result<StoreSizes> {
        #[cfg(feature = "e2e-encryption")]
        let crypto_store_size = if let Some(olm_machine) = self.olm_machine().await.as_ref()
            && let Ok(Some(store_size)) = olm_machine.store().get_size().await
        {
            Some(store_size)
        } else {
            None
        };
        #[cfg(not(feature = "e2e-encryption"))]
        let crypto_store_size = None;

        let state_store_size = self.state_store().get_size().await.ok().flatten();

        let event_cache_store_size = if let Some(clean_lock) =
            self.event_cache_store().lock().await?.as_clean()
            && let Ok(Some(store_size)) = clean_lock.get_size().await
        {
            Some(store_size)
        } else {
            None
        };

        let media_store_size = self.media_store().lock().await?.get_size().await.ok().flatten();

        #[cfg(feature = "experimental-search")]
        let search_index_size = self.search_index().size();
        #[cfg(not(feature = "experimental-search"))]
        let search_index_size = None;

        Ok(StoreSizes {
            crypto_store: crypto_store_size,
            state_store: state_store_size,
            event_cache_store: event_cache_store_size,
            media_store: media_store_size,
            search_index: search_index_size,
        })
    }

    /// Get a reference to the client's task monitor, for spawning background
    /// tasks.
    pub fn task_monitor(&self) -> &TaskMonitor {
        &self.inner.task_monitor
    }

    /// Add a subscriber for duplicate key upload error notifications triggered
    /// by requests to /keys/upload.
    #[cfg(feature = "e2e-encryption")]
    pub fn subscribe_to_duplicate_key_upload_errors(
        &self,
    ) -> broadcast::Receiver<Option<DuplicateOneTimeKeyErrorMessage>> {
        self.inner.duplicate_key_upload_error_sender.subscribe()
    }

    /// Check the record of whether we are waiting for an [MSC4268] key bundle
    /// for the given room.
    ///
    /// [MSC4268]: https://github.com/matrix-org/matrix-spec-proposals/pull/4268
    #[cfg(feature = "e2e-encryption")]
    pub async fn get_pending_key_bundle_details_for_room(
        &self,
        room_id: &RoomId,
    ) -> Result<Option<RoomPendingKeyBundleDetails>> {
        Ok(self.base_client().get_pending_key_bundle_details_for_room(room_id).await?)
    }

    /// Returns the [`DmRoomDefinition`] this client uses to check if a room is
    /// a DM.
    pub fn dm_room_definition(&self) -> &DmRoomDefinition {
        &self.inner.base_client.dm_room_definition
    }

    /// Replaces the [`MediaFetcher`] used to download media from the media
    /// server with the provided one.
    pub async fn set_media_fetcher(&self, media_fetcher: Arc<dyn MediaFetcher>) {
        *self.inner.media_fetcher.write().await = media_fetcher;
    }

    /// Returns the currently used [`MediaFetcher`] used to download media from
    /// the media server.
    pub async fn get_media_fetcher(&self) -> Arc<dyn MediaFetcher> {
        self.inner.media_fetcher.read().await.clone()
    }

    /// Sets what is told of every redaction [`Room::redact`] sends, before
    /// it is sent and once it is answered; `None` tells nothing. The send
    /// queue's redactions go through it too, under their transaction IDs.
    pub fn set_redaction_observer(
        &self,
        observer: Option<Arc<dyn crate::room::RedactionObserver>>,
    ) {
        *self.inner.redaction_observer.write().unwrap() = observer;
    }

    pub(crate) fn redaction_observer(&self) -> Option<Arc<dyn crate::room::RedactionObserver>> {
        self.inner.redaction_observer.read().unwrap().clone()
    }

    /// The redaction targets this client keeps for a consumer such as a
    /// local search index, and the rooms they withhold
    /// (`matrix_sdk_base::store::redaction_targets`).
    pub fn redaction_targets(&self) -> matrix_sdk_base::store::redaction_targets::RedactionTargets {
        self.base_client().redaction_targets().clone()
    }
}

/// Contains the disk size of the different stores, if known. It won't be
/// available for in-memory stores.
#[derive(Debug, Clone)]
pub struct StoreSizes {
    /// The size of the CryptoStore.
    pub crypto_store: Option<usize>,
    /// The size of the StateStore.
    pub state_store: Option<usize>,
    /// The size of the EventCacheStore.
    pub event_cache_store: Option<usize>,
    /// The size of the MediaStore.
    pub media_store: Option<usize>,
    /// The size of the search index.
    pub search_index: Option<usize>,
}

/// A custom to-device message received by the client.
///
/// Yielded by [`Client::subscribe_to_custom_to_device_messages`].
#[derive(Debug, Clone)]
pub struct ToDeviceMessage {
    /// The event as it was received, decrypted if it was sent encrypted.
    pub raw: Raw<AnyToDeviceEvent>,

    /// The encryption data of this message, if it was sent encrypted, or `None`
    /// if it arrived in the clear.
    ///
    /// When present, its `sender` is the cryptographically attested sender of
    /// the message, and should be trusted over the `sender` field of the event.
    pub encryption_info: Option<EncryptionInfo>,
}

/// Whether a to-device event type is used by the SDK for its own crypto
/// machinery, and must therefore not be exposed to, or sent on behalf of,
/// consumers of custom to-device messages.
///
/// `m.room.encrypted` is included because a to-device message that could not be
/// decrypted keeps that type.
pub(crate) fn is_internal_to_device_type(event_type: &ToDeviceEventType) -> bool {
    matches!(
        event_type.to_string().as_str(),
        "m.dummy"
            | "m.room_key"
            | "m.room_key_request"
            | "m.forwarded_room_key"
            | "m.key.verification.request"
            | "m.key.verification.ready"
            | "m.key.verification.start"
            | "m.key.verification.cancel"
            | "m.key.verification.accept"
            | "m.key.verification.key"
            | "m.key.verification.mac"
            | "m.key.verification.done"
            | "m.secret.request"
            | "m.secret.send"
            | "m.room.encrypted"
    )
}

#[cfg(any(feature = "testing", test))]
impl Client {
    /// Test helper to mark users as tracked by the crypto layer.
    #[cfg(feature = "e2e-encryption")]
    pub async fn update_tracked_users_for_testing(
        &self,
        user_ids: impl IntoIterator<Item = &UserId>,
    ) {
        let olm = self.olm_machine().await;
        let olm = olm.as_ref().unwrap();
        olm.update_tracked_users(user_ids).await.unwrap();
    }
}

/// A weak reference to the inner [`Client`], useful when trying to get a handle
/// on the owning client.
///
/// This is intended for use in background tasks that require a [`Client`], as
/// otherwise killing all the [`Client`] instances wouldn't be sufficient to
/// drop the underlying inner client, and resume in a memory leak at best, and
/// confusing background syncs for a supposedly dead client at worst.
#[derive(Clone, Debug)]
pub struct WeakClient {
    client: Weak<ClientInner>,
}

impl WeakClient {
    /// Construct a [`WeakClient`] from a `Arc<ClientInner>`.
    pub(crate) fn from_inner(client: &Arc<ClientInner>) -> Self {
        Self { client: Arc::downgrade(client) }
    }

    /// Attempts to get a [`Client`] from this [`WeakClient`].
    pub fn get(&self) -> Option<Client> {
        self.client.upgrade().map(|inner| Client { inner })
    }

    /// Gets the number of strong (`Arc`) pointers still pointing to this
    /// client.
    pub fn strong_count(&self) -> usize {
        self.client.strong_count()
    }
}

/// Information about the state of a room before we joined it.
#[derive(Debug, Clone)]
struct PreJoinRoomInfo {
    /// Changed for Dirac: the room these details are about.
    pub room_id: OwnedRoomId,
    /// Changed for Dirac: whether this client was in the room already.
    #[cfg_attr(not(feature = "e2e-encryption"), allow(dead_code))]
    pub joined: bool,
    /// Changed for Dirac: whether the room was an invite to a direct chat.
    pub direct_invite: bool,
}

/// The account's own membership of `room_id` in the rooms of a `/sync`
/// answer.
/// The connection of the sliding sync that asks about one room
/// ([`Client::ask_own_membership`]), apart from the room list's and the
/// encryption's: asked without a position each time, it changes neither.
const MEMBERSHIP_QUESTION_CONNECTION: &str = "chat.dirac.membership";

/// Whether a refusal says only that the account may not see what it asked
/// for in the room: Synapse answers `403`, Tuwunel and Continuwuity `404`.
fn not_shown(error: &HttpError) -> bool {
    error.as_client_api_error().is_some_and(|error| {
        matches!(error.status_code, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND)
            && !matches!(error.error_kind(), Some(ErrorKind::LimitExceeded(_)))
    })
}

/// What one of the account's own member events says: joined, left or banned
/// with it, or nothing for an invitation or a knock, whose stripped state
/// comes from elsewhere, and for an event that is not the account's own
/// member event.
fn own_member_answer(
    event: Option<Raw<AnySyncStateEvent>>,
    own_user_id: &UserId,
) -> Option<ServerMembership> {
    let event = event.filter(|raw| {
        raw.get_field::<String>("event_id").ok().flatten().is_some()
            && raw.get_field::<String>("type").ok().flatten().as_deref() == Some("m.room.member")
            && raw.get_field::<String>("state_key").ok().flatten().as_deref()
                == Some(own_user_id.as_str())
    })?;
    match membership_of(&event)?.as_str() {
        "join" => Some(ServerMembership::Joined(Some(event))),
        "leave" => Some(ServerMembership::Left(Some(event))),
        "ban" => Some(ServerMembership::Banned(Some(event))),
        _ => None,
    }
}

/// The `membership` of a member event's content.
fn membership_of<T>(raw: &Raw<T>) -> Option<String> {
    raw.get_field::<serde_json::Value>("content")
        .ok()
        .flatten()
        .and_then(|content| content["membership"].as_str().map(ToOwned::to_owned))
}

/// The account's membership of a room a sliding sync served
/// (step 2 of [`Client::ask_own_membership`]), from the room's state alone:
/// its stripped state for an invitation or a knock, or the account's own
/// member event among the room's current state. A timeline event is no
/// current state (a losing fork's leave can sit there), and a room served
/// without the account's member state says nothing: `None`.
fn own_membership_in(
    room: sync_events::msc4186::response::Room,
    own_user_id: &UserId,
) -> Option<ServerMembership> {
    if let Some(stripped) = room.invite_state {
        // A knock comes as stripped state too, with the account's knock in it.
        let knocking = stripped.iter().any(|raw| {
            is_own_member(raw, own_user_id) && membership_of(raw).as_deref() == Some("knock")
        });
        return Some(if knocking {
            ServerMembership::Knocked(stripped)
        } else {
            ServerMembership::Invited(stripped)
        });
    }
    let own_event =
        room.required_state.into_iter().rev().find(|raw| is_own_member(raw, own_user_id))?;
    match membership_of(&own_event)?.as_str() {
        "join" => Some(ServerMembership::Joined(Some(own_event))),
        "leave" => Some(ServerMembership::Left(Some(own_event))),
        "ban" => Some(ServerMembership::Banned(Some(own_event))),
        "knock" => Some(ServerMembership::Knocked(Vec::new())),
        "invite" => Some(ServerMembership::Invited(Vec::new())),
        _ => None,
    }
}

/// Whether an event is the account's own member event.
fn is_own_member<T>(raw: &Raw<T>, own_user_id: &UserId) -> bool {
    raw.get_field::<String>("type").ok().flatten().as_deref() == Some("m.room.member")
        && raw.get_field::<String>("state_key").ok().flatten().as_deref()
            == Some(own_user_id.as_str())
}

/// The homeserver served a room without the account's membership in it, and
/// does not list it as joined: nothing settles the account's membership
/// ([`Client::ask_own_membership`]), and it is asked again later.
#[derive(Debug)]
struct MembershipUnclear(OwnedRoomId);

impl fmt::Display for MembershipUnclear {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the homeserver's answers do not settle the account's membership of {}", self.0)
    }
}

impl std::error::Error for MembershipUnclear {}

// The http mocking library is not supported for wasm32
#[cfg(all(test, not(target_family = "wasm")))]
pub(crate) mod tests {
    use std::{
        collections::BTreeMap,
        pin::pin,
        sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        },
        time::Duration,
    };

    use assert_matches::assert_matches;
    use futures_util::{FutureExt, StreamExt};
    use js_int::{UInt, uint};
    use matrix_sdk_base::{
        RoomInfoNotableUpdateReasons, RoomState,
        read_receipts::ReadReceipts,
        store::{MemoryStore, StoreConfig},
        ttl::TtlValue,
    };
    use matrix_sdk_test::{
        JoinedRoomBuilder, SyncResponseBuilder, TestRoom, User, async_test,
        event_factory::EventFactory,
    };
    use strass::assert_let;
    #[cfg(target_family = "wasm")]
    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    use matrix_sdk_common::cross_process_lock::{
        CrossProcessLockConfig, MappedCrossProcessLockState,
    };
    use ruma::{
        MilliSecondsSinceUnixEpoch, RoomId, ServerName, UserId,
        api::{
            FeatureFlag, MatrixVersion,
            client::{
                retention::{
                    RoomIdOrAllRooms,
                    get_retention_configuration::msc1763::{LifetimeLimits, RetentionLimits},
                },
                room::create_room::v3::Request as CreateRoomRequest,
                rtc::{LiveKitRtcTransport, RtcTransport},
            },
        },
        assign, event_id,
        events::{
            ignored_user_list::IgnoredUserListEventContent,
            invite_permission_config::{
                InvitePermissionAction, InvitePermissionConfigEventContent,
            },
            media_preview_config::{InviteAvatars, MediaPreviewConfigEventContent, MediaPreviews},
            room::retention::RoomRetentionEventContent,
        },
        owned_device_id,
        presence::PresenceState,
        room_alias_id, room_id, user_id,
    };
    use serde_json::json;
    use stream_assert::{assert_next_matches, assert_pending};
    use tokio::{
        spawn,
        time::{sleep, timeout},
    };
    use url::Url;

    use super::Client;
    use crate::{
        Error, Result, assert_next_eq_with_timeout,
        client::{caches::CachedValue, futures::SendMediaUploadRequest},
        config::{RequestConfig, SyncSettings},
        futures::SendRequest,
        media::MediaError,
        test_utils::{
            client::MockClientBuilder,
            mocks::{MatrixMockServer, RoomSummaryResponseBuilder},
        },
    };

    #[async_test]
    async fn test_sync_presence_is_shared_by_client_clones_and_notification_child() {
        let client = MockClientBuilder::new(None).build().await;
        let clone = client.clone();
        let notification_client =
            client.notification_client(CrossProcessLockConfig::SingleProcess).await.unwrap();

        assert_eq!(client.sync_presence(), PresenceState::Online);
        assert_eq!(clone.sync_presence(), PresenceState::Online);
        assert_eq!(notification_client.sync_presence(), PresenceState::Online);

        client
            .set_presence(PresenceState::Unavailable, None, false)
            .await
            .expect("presence should update");

        assert_eq!(client.sync_presence(), PresenceState::Unavailable);
        assert_eq!(clone.sync_presence(), PresenceState::Unavailable);
        assert_eq!(notification_client.sync_presence(), PresenceState::Unavailable);

        notification_client
            .set_presence(PresenceState::Offline, None, false)
            .await
            .expect("presence should update");

        assert_eq!(client.sync_presence(), PresenceState::Offline);
        assert_eq!(clone.sync_presence(), PresenceState::Offline);
        assert_eq!(notification_client.sync_presence(), PresenceState::Offline);
    }

    // Without the `e2e-encryption` feature, the notification client has no
    // session and can't sync.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_disabled_event_cache_is_inherited_by_notification_client() {
        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| builder.with_event_cache(false))
            .build()
            .await;
        let notification_client =
            client.notification_client(CrossProcessLockConfig::SingleProcess).await.unwrap();
        assert!(client.event_cache().is_none());
        assert!(notification_client.event_cache().is_none());
    }

    #[async_test]
    async fn test_sync_once_uses_client_sync_presence_unless_overridden() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        {
            let _sync_guard = server
                .mock_sync()
                .set_presence_missing()
                .ok(|_| {})
                .expect(1)
                .mount_as_scoped()
                .await;

            client.sync_once(SyncSettings::new()).await.expect("sync should succeed");
        }

        client
            .set_presence(PresenceState::Offline, None, false)
            .await
            .expect("presence should update");

        {
            let _sync_guard = server
                .mock_sync()
                .set_presence("offline")
                .ok(|_| {})
                .expect(1)
                .mount_as_scoped()
                .await;

            client.sync_once(SyncSettings::new()).await.expect("sync should succeed");
        }

        {
            let _sync_guard = server
                .mock_sync()
                .set_presence("unavailable")
                .ok(|_| {})
                .expect(1)
                .mount_as_scoped()
                .await;

            client
                .sync_once(SyncSettings::new().set_presence(PresenceState::Unavailable))
                .await
                .expect("sync should succeed");
        }
    }

    #[async_test]
    async fn test_set_presence_sends_presence_status_update() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let state = PresenceState::Online;
        let status_msg = "Here".to_owned();

        server.mock_update_presence(&state, Some(&status_msg)).ok().expect(1).mount().await;

        client
            .set_presence(state.clone(), Some(status_msg), true)
            .await
            .expect("presence update should succeed");

        assert_eq!(client.sync_presence(), state);
    }

    #[async_test]
    async fn test_set_presence_requires_authentication() {
        let client = MockClientBuilder::new(None).unlogged().build().await;

        assert_matches!(
            client.set_presence(PresenceState::Unavailable, None, true).await,
            Err(Error::AuthenticationRequired)
        );
    }

    #[async_test]
    async fn test_set_presence_without_immediate_does_not_require_authentication() {
        let client = MockClientBuilder::new(None).unlogged().build().await;

        client
            .set_presence(PresenceState::Offline, None, false)
            .await
            .expect("presence should update");

        assert_eq!(client.sync_presence(), PresenceState::Offline);
    }

    #[async_test]
    async fn test_fetch_presence_returns_the_users_presence() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let alice = user_id!("@alice:example.org");

        server.mock_get_presence(alice).ok(&PresenceState::Unavailable).expect(1).mount().await;

        let response = client.fetch_presence(alice).await.expect("presence lookup should succeed");

        assert_eq!(response.presence, PresenceState::Unavailable);
    }

    #[async_test]
    async fn test_account_data() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let f = EventFactory::new();
        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_global_account_data(f.ignored_user_list([User::Bob.into()]));
            })
            .await;

        let content = client
            .account()
            .account_data::<IgnoredUserListEventContent>()
            .await
            .unwrap()
            .unwrap()
            .deserialize()
            .unwrap();

        assert_eq!(content.ignored_users.len(), 1);
    }

    #[async_test]
    async fn test_successful_discovery() {
        // Imagine this is `matrix.org`.
        let server = MatrixMockServer::new().await;
        let server_url = server.uri();

        // Imagine this is `matrix-client.matrix.org`.
        let homeserver = MatrixMockServer::new().await;
        let homeserver_url = homeserver.uri();

        // Imagine Alice has the user ID `@alice:matrix.org`.
        let domain = server_url.strip_prefix("http://").unwrap();
        let alice = UserId::parse("@alice:".to_owned() + domain).unwrap();

        // The `.well-known` is on the server (e.g. `matrix.org`).
        server
            .mock_well_known()
            .ok_with_homeserver_url(&homeserver_url)
            .mock_once()
            .named("well-known")
            .mount()
            .await;

        // The `/versions` is on the homeserver (e.g.
        // `matrix-client.matrix.org`).
        homeserver.mock_versions().ok().mock_once().named("versions").mount().await;

        let client = Client::builder()
            .insecure_server_name_no_tls(alice.server_name())
            .build()
            .await
            .unwrap();

        assert_eq!(client.server().unwrap(), Url::parse(&server_url).unwrap());
        assert_eq!(client.homeserver(), Url::parse(&homeserver_url).unwrap());
        client.server_versions().await.unwrap();
    }

    #[async_test]
    async fn test_homeserver_swap_resets_server_field() {
        let homeserver = MatrixMockServer::new().await;
        let homeserver_url = homeserver.uri();

        let domain = homeserver_url.strip_prefix("http://").unwrap();
        let alice = UserId::parse("@alice:".to_owned() + domain).unwrap();

        homeserver.mock_well_known().ok().mock_once().named("well-known").mount().await;

        let client = Client::builder()
            .insecure_server_name_no_tls(alice.server_name())
            .build()
            .await
            .unwrap();

        assert_eq!(client.server().unwrap(), Url::parse(&homeserver_url).unwrap());
        assert_eq!(client.homeserver(), Url::parse(&homeserver_url).unwrap());

        let new_server = Url::parse("http://example.org").unwrap();
        // Since we're explicitly setting the server to something else, like we
        // might do during QR code login...
        client.set_homeserver(new_server.clone());

        // The new URL should be set in the homeserver field.
        assert_eq!(client.homeserver(), new_server);
        // But the server field should be set to empty, since we didn't do any
        // discovery now.
        assert!(client.server().is_none())
    }

    #[async_test]
    async fn test_discovery_broken_server() {
        let server = MatrixMockServer::new().await;
        let server_url = server.uri();
        let domain = server_url.strip_prefix("http://").unwrap();
        let alice = UserId::parse("@alice:".to_owned() + domain).unwrap();

        server.mock_well_known().error404().mock_once().named("well-known").mount().await;

        assert!(
            Client::builder()
                .insecure_server_name_no_tls(alice.server_name())
                .build()
                .await
                .is_err(),
            "Creating a client from a user ID should fail when the .well-known request fails."
        );
    }

    #[async_test]
    async fn test_room_creation() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let f = EventFactory::new().sender(User::Alice);

        let room = server
            .sync_room(
                &client,
                JoinedRoomBuilder::default()
                    .add_state_event(f.member(User::Alice).display_name("example"))
                    .add_state_event(f.power_levels()),
            )
            .await;

        assert_eq!(room.state(), RoomState::Joined);
    }

    #[async_test]
    async fn test_retry_limit_http_requests() {
        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| builder.request_config(RequestConfig::new().retry_limit(4)))
            .build()
            .await;

        assert!(client.request_config().retry_limit.unwrap() == 4);

        server.mock_who_am_i().error500().expect(4).mount().await;

        client.whoami().await.unwrap_err();
    }

    #[async_test]
    async fn test_retry_timeout_http_requests() {
        // Keep this timeout small so that the test doesn't take long
        let retry_timeout = Duration::from_secs(5);
        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| {
                builder.request_config(RequestConfig::new().max_retry_time(retry_timeout))
            })
            .build()
            .await;

        assert!(client.request_config().max_retry_time.unwrap() == retry_timeout);

        server.mock_login().error500().expect(2..).mount().await;

        client.matrix_auth().login_username("example", "wordpass").send().await.unwrap_err();
    }

    #[async_test]
    async fn test_short_retry_initial_http_requests() {
        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| builder.request_config(RequestConfig::short_retry()))
            .build()
            .await;

        server.mock_login().error500().expect(3..).mount().await;

        client.matrix_auth().login_username("example", "wordpass").send().await.unwrap_err();
    }

    #[async_test]
    async fn test_no_retry_http_requests() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_devices().error500().mock_once().mount().await;

        client.devices().await.unwrap_err();
    }

    #[async_test]
    async fn test_set_homeserver() {
        let client = MockClientBuilder::new(None).build().await;
        assert_eq!(client.homeserver().as_ref(), "http://localhost/");

        let homeserver = Url::parse("http://example.com/").unwrap();
        client.set_homeserver(homeserver.clone());
        assert_eq!(client.homeserver(), homeserver);
    }

    #[async_test]
    async fn test_search_user_request() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_user_directory().ok().mock_once().mount().await;

        let response = client.search_users("test", 50).await.unwrap();
        assert_eq!(response.results.len(), 1);
        let result = &response.results[0];
        assert_eq!(result.user_id.to_string(), "@test:example.me");
        assert_eq!(result.display_name.clone().unwrap(), "Test");
        assert_eq!(result.avatar_url.clone().unwrap().to_string(), "mxc://example.me/someid");
        assert!(!response.limited);
    }

    #[async_test]
    async fn test_request_unstable_features() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().no_server_versions().build().await;

        server
            .mock_versions()
            .with_feature("org.matrix.e2e_cross_signing", true)
            .ok()
            .mock_once()
            .mount()
            .await;

        let unstable_features = client.unstable_features().await.unwrap();
        assert!(unstable_features.contains(&FeatureFlag::from("org.matrix.e2e_cross_signing")));
        assert!(!unstable_features.contains(&FeatureFlag::from("you.shall.pass")));
    }

    #[async_test]
    async fn test_rtc_livekit_endpoints_path_selection() {
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{method, path},
        };

        for (stable, prefix) in
            [(false, "/_matrix/client/unstable/io.element.msc4195"), (true, "/_matrix/client/v1")]
        {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().no_server_versions().build().await;

            server
                .mock_versions()
                .with_feature("org.matrix.msc4195.stable", stable)
                .ok()
                .mock_once()
                .mount()
                .await;

            Mock::given(method("POST"))
                .and(path(format!("{prefix}/rtc/livekit/get_token")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "jwt": "the-jwt" })))
                .expect(1)
                .mount(server.server())
                .await;

            Mock::given(method("POST"))
                .and(path(format!("{prefix}/rtc/livekit/delegate_delayed_leave")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
                .expect(1)
                .mount(server.server())
                .await;

            let room_id = ruma::owned_room_id!("!1:example.org");

            let response = client
                .rtc_livekit_get_token(
                    "wss://livekit.example.org".to_owned(),
                    room_id.clone(),
                    "m.call".to_owned(),
                    "member-id".to_owned(),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(response.jwt, "the-jwt");

            client
                .rtc_livekit_delegate_delayed_leave(
                    "wss://livekit.example.org".to_owned(),
                    room_id,
                    "m.call".to_owned(),
                    "member-id".to_owned(),
                    "delay-id".to_owned(),
                )
                .await
                .unwrap();
        }
    }

    #[async_test]
    async fn test_can_homeserver_push_encrypted_event_to_device() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().no_server_versions().build().await;

        server.mock_versions().with_push_encrypted_events().ok().mock_once().mount().await;

        let msc4028_enabled = client.can_homeserver_push_encrypted_event_to_device().await.unwrap();
        assert!(msc4028_enabled);
    }

    #[cfg(feature = "unstable-msc4354")]
    #[async_test]
    async fn test_supports_sticky_events() {
        // A homeserver that doesn't advertise the feature.
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().no_server_versions().build().await;

        server.mock_versions().ok().mock_once().mount().await;

        assert!(!client.supports_sticky_events().await.unwrap());

        // A homeserver that does.
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().no_server_versions().build().await;

        server.mock_versions().with_sticky_events().ok().mock_once().mount().await;

        assert!(client.supports_sticky_events().await.unwrap());
    }

    #[async_test]
    async fn test_recently_visited_rooms() {
        let room_1 = TestRoom::Default;
        let room_2 = TestRoom::V12;

        // Tracking recently visited rooms requires authentication
        let client = MockClientBuilder::new(None).unlogged().build().await;
        assert_matches!(
            client.account().track_recently_visited_room(room_1.into()).await,
            Err(Error::AuthenticationRequired)
        );

        let client = MockClientBuilder::new(None).build().await;
        let account = client.account();

        // We should start off with an empty list
        assert_eq!(account.get_recently_visited_rooms().await.unwrap().len(), 0);

        // Tracking a valid room id should add it to the list
        account.track_recently_visited_room(room_1.into()).await.unwrap();
        assert_eq!(account.get_recently_visited_rooms().await.unwrap(), &[room_1]);

        // And the existing list shouldn't be changed
        assert_eq!(account.get_recently_visited_rooms().await.unwrap(), &[room_1]);

        // Tracking the same room again shouldn't change the list
        account.track_recently_visited_room(room_1.into()).await.unwrap();
        assert_eq!(account.get_recently_visited_rooms().await.unwrap(), &[room_1]);

        // Tracking a second room should add it to the front of the list
        account.track_recently_visited_room(room_2.into()).await.unwrap();
        assert_eq!(account.get_recently_visited_rooms().await.unwrap(), &[room_2, room_1]);

        // Tracking the first room yet again should move it to the front of the
        // list
        account.track_recently_visited_room(room_1.into()).await.unwrap();
        assert_eq!(account.get_recently_visited_rooms().await.unwrap(), &[room_1, room_2]);

        // Tracking should be capped at 20
        for n in 0..20 {
            account
                .track_recently_visited_room(RoomId::parse(format!("!{n}:localhost")).unwrap())
                .await
                .unwrap();
        }

        assert_eq!(account.get_recently_visited_rooms().await.unwrap().len(), 20);

        // And the initial rooms should've been pushed out
        let rooms = account.get_recently_visited_rooms().await.unwrap();
        assert!(!rooms.contains(&room_1.into()));
        assert!(!rooms.contains(&room_2.into()));

        // And the last tracked room should be the first
        assert_eq!(rooms.first().unwrap(), "!19:localhost");
    }

    #[async_test]
    async fn test_client_no_cycle_with_event_cache() {
        let client = MockClientBuilder::new(None).build().await;

        // Wait for the init tasks to die.
        sleep(Duration::from_secs(1)).await;

        let weak_client = client.downgrade();
        assert_eq!(weak_client.strong_count(), 1);

        {
            // Have the client know the room.
            let response = SyncResponseBuilder::default()
                .add_joined_room(JoinedRoomBuilder::default())
                .build_sync_response();
            client.inner.base_client.receive_sync_response(response).await.unwrap();

            let (_room_event_cache, _drop_handles) =
                client.event_cache().unwrap().room(TestRoom::Default.into()).await.unwrap();
        }

        drop(client);

        // Give a bit of time for background tasks to die.
        sleep(Duration::from_secs(1)).await;

        // The weak client must be the last reference to the client now.
        assert_eq!(weak_client.strong_count(), 0);
        let client = weak_client.get();
        assert!(
            client.is_none(),
            "too many strong references to the client: {}",
            Arc::strong_count(&client.unwrap().inner)
        );
    }

    #[async_test]
    async fn test_supported_versions_caching() {
        let server = MatrixMockServer::new().await;

        let versions_mock = server
            .mock_versions()
            .expect_default_access_token()
            .with_feature("org.matrix.e2e_cross_signing", true)
            .ok()
            .named("first versions mock")
            .expect(1)
            .mount_as_scoped()
            .await;

        let memory_store = Arc::new(MemoryStore::new());
        let client = server
            .client_builder()
            .no_server_versions()
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                        .state_store(memory_store.clone()),
                )
            })
            .build()
            .await;

        assert!(client.server_versions().await.unwrap().contains(&MatrixVersion::V1_0));

        // The result was cached.
        assert_matches!(client.supported_versions_cached().await, Ok(Some(_)));
        // This subsequent call hits the in-memory cache.
        assert!(client.server_versions().await.unwrap().contains(&MatrixVersion::V1_0));

        drop(client);

        let client = server
            .client_builder()
            .no_server_versions()
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                        .state_store(memory_store.clone()),
                )
            })
            .build()
            .await;

        // These calls to the new client hit the on-disk cache.
        assert!(
            client
                .unstable_features()
                .await
                .unwrap()
                .contains(&FeatureFlag::from("org.matrix.e2e_cross_signing"))
        );

        let supported = client.supported_versions().await.unwrap();
        assert!(supported.versions.contains(&MatrixVersion::V1_0));
        assert!(supported.features.contains(&FeatureFlag::from("org.matrix.e2e_cross_signing")));

        // Then this call hits the in-memory cache.
        let supported = client.supported_versions().await.unwrap();
        assert!(supported.versions.contains(&MatrixVersion::V1_0));
        assert!(supported.features.contains(&FeatureFlag::from("org.matrix.e2e_cross_signing")));

        drop(versions_mock);

        // Now, reset the cache, and observe the endpoint being called again
        // once.
        client.reset_supported_versions().await.unwrap();

        server.mock_versions().ok().expect(2).named("second versions mock").mount().await;

        // Hits network again.
        assert!(client.server_versions().await.unwrap().contains(&MatrixVersion::V1_0));
        // Hits in-memory cache again.
        assert!(client.server_versions().await.unwrap().contains(&MatrixVersion::V1_0));
        assert_matches!(client.inner.caches.supported_versions.value(), CachedValue::Cached(value) if !value.has_expired());

        // Force an expiry of the data.
        let supported_versions = client.supported_versions_cached().await.unwrap().unwrap();
        let mut ttl_value = TtlValue::new(supported_versions);
        ttl_value.expire();
        client.inner.caches.supported_versions.set_value(ttl_value);

        // Call the method to trigger a cache refresh background task.
        client.supported_versions_cached().await.unwrap().unwrap();

        // We wait for the task to finish, the endpoint should have been called
        // again.
        sleep(Duration::from_secs(1)).await;
        assert_matches!(client.inner.caches.supported_versions.value(), CachedValue::Cached(value) if !value.has_expired());
    }

    #[async_test]
    async fn test_well_known_caching() {
        let server = MatrixMockServer::new().await;
        let server_url = server.uri();
        let domain = server_url.strip_prefix("http://").unwrap();
        let server_name = <&ServerName>::try_from(domain).unwrap();
        let rtc_foci = vec![RtcTransport::LiveKit(LiveKitRtcTransport::new(
            "wss://livekit.example.com".to_owned(),
        ))];

        let well_known_mock = server
            .mock_well_known()
            .ok()
            .named("well known mock")
            .expect(2) // One for ClientBuilder discovery, one for the ServerInfo cache.
            .mount_as_scoped()
            .await;

        let memory_store = Arc::new(MemoryStore::new());
        let client = Client::builder()
            .insecure_server_name_no_tls(server_name)
            .store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .state_store(memory_store.clone()),
            )
            .build()
            .await
            .unwrap();

        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        // This subsequent call hits the in-memory cache.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        drop(client);

        let client = server
            .client_builder()
            .no_server_versions()
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                        .state_store(memory_store.clone()),
                )
            })
            .build()
            .await;

        // This call to the new client hits the on-disk cache.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        // Then this call hits the in-memory cache.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        drop(well_known_mock);

        // Now, reset the cache, and observe the endpoints being called again
        // once.
        client.reset_well_known().await.unwrap();

        server.mock_well_known().ok().named("second well known mock").expect(2).mount().await;

        // Hits network again.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);
        // Hits in-memory cache again.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        // Force an expiry of the data.
        let well_known = client.well_known().await;
        let mut ttl_value = TtlValue::new(well_known);
        ttl_value.expire();
        client.inner.caches.well_known.set_value(ttl_value);

        // Call the method again to trigger a cache refresh background task.
        client.well_known().await;

        // We wait for the task to finish, the endpoint should have been called
        // again. We need to wait a bit because the first requests using the
        // server name of the user will fail, only the requests using the
        // homeserver URL will succeed.
        sleep(Duration::from_secs(5)).await;
        assert_matches!(client.inner.caches.well_known.value(), CachedValue::Cached(value) if !value.has_expired());
    }

    #[async_test]
    async fn test_rtc_transports_caching() {
        let server = MatrixMockServer::new().await;
        let transports = vec![RtcTransport::LiveKit(LiveKitRtcTransport::new(
            "wss://livekit.example.com".to_owned(),
        ))];

        server
            .mock_versions()
            .with_feature("org.matrix.msc4143.stable", true)
            .ok()
            .named("versions mock")
            .expect(1)
            .mount()
            .await;

        let transports_mock = server
            .mock_get_rtc_transports()
            .ok()
            .named("first transports mock")
            .expect(1)
            .mount_as_scoped()
            .await;

        let client = server.client_builder().no_server_versions().build().await;

        // First call hits the network.
        assert_eq!(client.rtc_transports().await.unwrap(), Some(transports.clone()));
        // Subsequent call hits the in-memory cache.
        assert_eq!(client.rtc_transports().await.unwrap(), Some(transports.clone()));
        assert_matches!(client.inner.caches.rtc_transports.value(), CachedValue::Cached(value) if !value.has_expired());

        drop(transports_mock);

        // Reset the cache, and observe the endpoint being called again once.
        client.reset_rtc_transports();

        server
            .mock_get_rtc_transports()
            .ok()
            .named("second transports mock")
            .expect(2)
            .mount()
            .await;

        // Hits network again.
        assert_eq!(client.rtc_transports().await.unwrap(), Some(transports.clone()));
        // Hits in-memory cache again.
        assert_eq!(client.rtc_transports().await.unwrap(), Some(transports.clone()));

        // Force an expiry of the data.
        let mut ttl_value = TtlValue::new(Some(transports.clone()));
        ttl_value.expire();
        client.inner.caches.rtc_transports.set_value(ttl_value);

        // Call the method again to trigger a cache refresh background task.
        client.rtc_transports().await.unwrap();

        // We wait for the task to finish, the endpoint should have been called
        // again.
        sleep(Duration::from_secs(1)).await;
        assert_matches!(client.inner.caches.rtc_transports.value(), CachedValue::Cached(value) if !value.has_expired());
    }

    #[async_test]
    async fn test_rtc_transports_unsupported_caching() {
        let server = MatrixMockServer::new().await;

        // Neither the stable nor unstable RTC transport endpoints are
        // implemented.
        server
            .mock_get_rtc_transports()
            .error_unrecognized()
            .named("transports mock")
            .expect(0)
            .mount()
            .await;
        server
            .mock_get_rtc_transports_unstable()
            .error_unrecognized()
            .named("unstable transports mock")
            .expect(0)
            .mount()
            .await;

        let client = server.client_builder().build().await;

        // First call hits the network and gets a 404, which is cached as `None`
        // (unsupported), distinct from `Some(vec![])` (supported but empty).
        assert_eq!(client.rtc_transports().await.unwrap(), None);
        // Subsequent call hits the in-memory cache, without re-hitting the
        // endpoint.
        assert_eq!(client.rtc_transports().await.unwrap(), None);
        assert_matches!(client.inner.caches.rtc_transports.value(), CachedValue::Cached(value) if !value.has_expired());
    }

    /// Mounts scoped mocks for the stable and unstable RTC transports endpoints
    /// which respond with `M_UNRECOGNIZED` if unsupported, and mounts a scoped
    /// `/versions` mock advertising the right unstable features.
    async fn mock_rtc_transports(
        server: &MatrixMockServer,
        supported: bool,
        unstable_supported: bool,
    ) -> (wiremock::MockGuard, wiremock::MockGuard, wiremock::MockGuard) {
        let endpoint_mock = {
            let endpoint = server.mock_get_rtc_transports();
            let mock = if supported { endpoint.ok() } else { endpoint.error_unrecognized() };
            mock.named("transports mock")
                .expect(if supported { 1 } else { 0 })
                .mount_as_scoped()
                .await
        };

        let unstable_endpoint_mock = {
            let endpoint = server.mock_get_rtc_transports_unstable();
            let mock =
                if unstable_supported { endpoint.ok() } else { endpoint.error_unrecognized() };
            mock.named("unstable transports mock")
                // Stable endpoint must not be supported for the unstable
                // endpoint to be tried
                .expect(if !supported && unstable_supported { 1 } else { 0 })
                .mount_as_scoped()
                .await
        };

        let versions_mock = server
            .mock_versions()
            .with_feature("org.matrix.msc4143.stable", supported)
            .with_feature("org.matrix.msc4143", unstable_supported)
            .ok()
            .named("versions mock")
            .expect(1)
            .mount_as_scoped()
            .await;

        (endpoint_mock, unstable_endpoint_mock, versions_mock)
    }

    #[async_test]
    async fn test_discover_rtc_transports_prefers_stable_endpoint() {
        let server = MatrixMockServer::new().await;
        let transports = vec![RtcTransport::LiveKit(LiveKitRtcTransport::new(
            "wss://livekit.example.com".to_owned(),
        ))];

        let _transports_mocks = mock_rtc_transports(&server, true, true).await;

        // The homeserver implements the discovery endpoint, so the well-known
        // must not be queried at all.
        let _well_known_mock = server
            .mock_well_known()
            .ok()
            .named("well-known mock")
            .expect(0)
            .mount_as_scoped()
            .await;

        let client = server.client_builder().no_server_versions().build().await;

        assert_eq!(client.discover_rtc_transports().await.unwrap(), Some(transports));
    }

    #[async_test]
    async fn test_discover_rtc_transports_falls_back_to_unstable_endpoint() {
        let server = MatrixMockServer::new().await;
        let transports = vec![RtcTransport::LiveKit(LiveKitRtcTransport::new(
            "wss://livekit.example.com".to_owned(),
        ))];

        let _transports_mocks = mock_rtc_transports(&server, false, true).await;

        // The homeserver implements the discovery endpoint, so the well-known
        // must not be queried at all.
        let _well_known_mock = server
            .mock_well_known()
            .ok()
            .named("well-known mock")
            .expect(0)
            .mount_as_scoped()
            .await;

        let client = server.client_builder().no_server_versions().build().await;

        assert_eq!(client.discover_rtc_transports().await.unwrap(), Some(transports));
    }

    #[async_test]
    async fn test_discover_rtc_transports_falls_back_to_well_known() {
        let server = MatrixMockServer::new().await;
        // The `m.rtc_foci` advertised by `WellKnownEndpoint::ok`.
        let rtc_foci = vec![RtcTransport::LiveKit(LiveKitRtcTransport::new(
            "wss://livekit.example.com".to_owned(),
        ))];

        let _transports_mocks = mock_rtc_transports(&server, false, false).await;

        let _well_known_mock = server
            .mock_well_known()
            .ok()
            .named("well-known mock")
            .expect(1)
            .mount_as_scoped()
            .await;

        let client = server.client_builder().no_server_versions().build().await;

        // The homeserver doesn't implement the discovery endpoint, so the
        // well-known foci are used instead.
        assert_eq!(client.discover_rtc_transports().await.unwrap(), Some(rtc_foci));
    }

    #[async_test]
    async fn test_discover_rtc_transports_stale_versions_falls_back_to_well_known() {
        let server = MatrixMockServer::new().await;
        // The `m.rtc_foci` advertised by `WellKnownEndpoint::ok`.
        let rtc_foci = vec![RtcTransport::LiveKit(LiveKitRtcTransport::new(
            "wss://livekit.example.com".to_owned(),
        ))];

        // Simulate a server which has recently disabled support for the
        // discovery endpoints, leaving a stale `/versions` cache which still
        // leads the client to believe that they're supported.
        let _versions_mock = server
            .mock_versions()
            .with_feature("org.matrix.msc4143.stable", true)
            .with_feature("org.matrix.msc4143", true)
            .ok()
            .named("versions mock")
            .expect(1)
            .mount_as_scoped()
            .await;

        let _endpoint_mock = server
            .mock_get_rtc_transports()
            .error_unrecognized()
            .named("transports mock")
            .expect(1)
            .mount_as_scoped()
            .await;
        let _unstable_endpoint_mock = server
            .mock_get_rtc_transports_unstable()
            .error_unrecognized()
            .named("unstable transports mock")
            .expect(1)
            .mount_as_scoped()
            .await;
        let _well_known_mock = server
            .mock_well_known()
            .ok()
            .named("well-known mock")
            .expect(1)
            .mount_as_scoped()
            .await;

        let client = server.client_builder().no_server_versions().build().await;

        // The client should realize the endpoints are actually unsupported and
        // fall back to well-known foci.
        assert_eq!(client.discover_rtc_transports().await.unwrap(), Some(rtc_foci));
    }

    /// Mounts a well-known mock that must never be hit.
    async fn mock_well_known_never_called(server: &MatrixMockServer) -> wiremock::MockGuard {
        server.mock_well_known().ok().named("well-known mock").expect(0).mount_as_scoped().await
    }

    #[async_test]
    async fn test_well_known_lookup_disabled() {
        let server = MatrixMockServer::new().await;

        let _transports_mocks = mock_rtc_transports(&server, false, false).await;

        // There should be no requests to fetch the well-known.
        let _well_known_mock = mock_well_known_never_called(&server).await;

        // Disable well-known lookups at client build time.
        let client = server
            .client_builder()
            .no_server_versions()
            .on_builder(|builder| builder.disable_well_known_lookup(true))
            .build()
            .await;

        // The homeserver doesn't implement the discovery endpoint, and falling
        // back to the well-known isn't allowed, so nothing could be discovered.
        assert_eq!(client.discover_rtc_transports().await.unwrap(), None);
        // The other well-known consumers are disabled too.
        assert!(client.well_known_rtc_transports().await.unwrap().is_empty());
        assert!(client.tile_server().await.is_none());
        assert!(client.fetch_client_well_known().await.is_none());
    }

    #[async_test]
    async fn test_well_known_lookup_disabled_after_build() {
        let server = MatrixMockServer::new().await;

        let _transports_mocks = mock_rtc_transports(&server, false, false).await;

        // There should be no requests to fetch the well-known.
        let _well_known_mock = mock_well_known_never_called(&server).await;

        // Disable well-known lookups after building the client.
        let client = server.client_builder().no_server_versions().build().await;
        client.disable_well_known_lookup(true);

        // The homeserver doesn't implement the discovery endpoint, and falling
        // back to the well-known isn't allowed, so nothing could be discovered.
        assert_eq!(client.discover_rtc_transports().await.unwrap(), None);
        // The other well-known consumers are disabled too.
        assert!(client.well_known_rtc_transports().await.unwrap().is_empty());
        assert!(client.tile_server().await.is_none());
        assert!(client.fetch_client_well_known().await.is_none());
    }

    #[async_test]
    async fn test_missing_well_known_caching() {
        let server = MatrixMockServer::new().await;
        let rtc_foci: Vec<RtcTransport> = vec![];

        let well_known_mock = server
            .mock_well_known()
            .error_unrecognized()
            .named("first well-known mock")
            .expect(1)
            .mount_as_scoped()
            .await;

        let memory_store = Arc::new(MemoryStore::new());
        let client = server
            .client_builder()
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                        .state_store(memory_store.clone()),
                )
            })
            .build()
            .await;

        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        // This subsequent call hits the in-memory cache.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        drop(client);

        let client = server
            .client_builder()
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                        .state_store(memory_store.clone()),
                )
            })
            .build()
            .await;

        // This call to the new client hits the on-disk cache.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        // Then this call hits the in-memory cache.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);

        drop(well_known_mock);

        // Now, reset the cache, and observe the endpoints being called again
        // once.
        client.reset_well_known().await.unwrap();

        server
            .mock_well_known()
            .error_unrecognized()
            .expect(1)
            .named("second well-known mock")
            .mount()
            .await;

        // Hits network again.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);
        // Hits in-memory cache again.
        assert_eq!(client.well_known_rtc_transports().await.unwrap(), rtc_foci);
    }

    #[async_test]
    async fn test_no_network_doesnt_cause_infinite_retries() {
        // We want infinite retries for transient errors.
        let client = MockClientBuilder::new(None)
            .on_builder(|builder| builder.request_config(RequestConfig::new()))
            .build()
            .await;

        // We don't define a mock server on purpose here, so that the error is
        // really a network error.
        client.whoami().await.unwrap_err();
    }

    #[async_test]
    async fn test_await_room_remote_echo_returns_the_room_if_it_was_already_synced() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let room_id = TestRoom::Default;

        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_joined_room(JoinedRoomBuilder::default());
            })
            .await;

        let room = client.await_room_remote_echo(room_id.into()).now_or_never().unwrap();
        assert_eq!(room.room_id(), room_id);
    }

    #[async_test]
    async fn test_await_room_remote_echo_returns_the_room_when_it_is_ready() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let room_id = TestRoom::Default;

        let client = Arc::new(client);

        // Perform the /sync request with a delay so it starts after the
        // `await_room_remote_echo` call has happened
        spawn({
            let client = client.clone();
            async move {
                sleep(Duration::from_millis(100)).await;

                server
                    .mock_sync()
                    .ok_and_run(&client, |builder| {
                        builder.add_joined_room(JoinedRoomBuilder::default());
                    })
                    .await;
            }
        });

        let room = timeout(Duration::from_secs(10), client.await_room_remote_echo(room_id.into()))
            .await
            .unwrap();
        assert_eq!(room.room_id(), room_id);
    }

    #[async_test]
    async fn test_await_room_remote_echo_will_timeout_if_no_room_is_found() {
        let client = MockClientBuilder::new(None).build().await;

        // Room is not present so the client won't be able to find it. The call
        // will timeout.
        timeout(Duration::from_secs(1), client.await_room_remote_echo(TestRoom::Default.into()))
            .await
            .unwrap_err();
    }

    #[async_test]
    async fn test_await_room_remote_echo_will_timeout_if_room_is_found_but_not_synced() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_create_room().ok().mount().await;

        // Create a room in the internal store
        let room = client
            .create_room(assign!(CreateRoomRequest::new(), {
                invite: vec![],
                is_direct: false,
            }))
            .await
            .unwrap();

        // Room is locally present, but not synced, the call will timeout
        timeout(Duration::from_secs(1), client.await_room_remote_echo(room.room_id()))
            .await
            .unwrap_err();
    }

    #[async_test]
    async fn test_create_room_is_not_retried() {
        let server = MatrixMockServer::new().await;

        let client = server
            .client_builder()
            .on_builder(|builder| builder.request_config(RequestConfig::new().retry_limit(3)))
            .build()
            .await;

        // Creating a room isn't idempotent, so retrying could create duplicate
        // rooms.
        server.mock_create_room().error500().expect(1).mount().await;

        client.create_room(CreateRoomRequest::new()).await.unwrap_err();
    }

    #[async_test]
    async fn test_is_room_alias_available_if_alias_is_not_resolved() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_directory_resolve_alias().not_found().expect(1).mount().await;

        let ret = client.is_room_alias_available(room_alias_id!("#some_alias:matrix.org")).await;
        assert_matches!(ret, Ok(true));
    }

    #[async_test]
    async fn test_is_room_alias_available_if_alias_is_resolved() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_room_directory_resolve_alias()
            .ok("!some_room_id:matrix.org", Vec::new())
            .expect(1)
            .mount()
            .await;

        let ret = client.is_room_alias_available(room_alias_id!("#some_alias:matrix.org")).await;
        assert_matches!(ret, Ok(false));
    }

    #[async_test]
    async fn test_is_room_alias_available_if_error_found() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_directory_resolve_alias().error500().expect(1).mount().await;

        let ret = client.is_room_alias_available(room_alias_id!("#some_alias:matrix.org")).await;
        assert_matches!(ret, Err(_));
    }

    #[async_test]
    async fn test_create_room_alias() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_directory_create_room_alias().ok().expect(1).mount().await;

        let ret = client
            .create_room_alias(room_alias_id!("#some_alias:matrix.org"), TestRoom::Default.into())
            .await;
        assert_matches!(ret, Ok(()));
    }

    #[async_test]
    async fn test_join_room_by_id_or_alias() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let target_room_id = TestRoom::Default;
        let target_alias = room_alias_id!("#some_alias:matrix.org");

        server
            .mock_room_join_by_id_or_alias(target_room_id)
            .ok(target_room_id)
            .expect(1)
            .mount()
            .await;

        server
            .mock_room_join_by_id_or_alias(target_alias)
            .ok(target_room_id)
            .expect(1)
            .mount()
            .await;

        server
            .mock_room_directory_resolve_alias()
            .ok(target_room_id.as_str(), Vec::new())
            .mount()
            .await;

        let ret = client.join_room_by_id_or_alias(target_alias.into(), &[]).await;
        assert!(ret.is_ok());

        let ret = client.join_room_by_id_or_alias(target_room_id.into(), &[]).await;
        assert!(ret.is_ok());
    }

    #[async_test]
    async fn test_room_preview_for_invited_room_hits_summary_endpoint() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let room_id = TestRoom::Default;

        // Make sure the summary endpoint is called once
        server
            .mock_room_summary()
            .ok(RoomSummaryResponseBuilder::new(room_id))
            .mock_once()
            .mount()
            .await;

        // We create a locally cached invited room
        let invited_room =
            client.inner.base_client.get_or_create_room(room_id.into(), RoomState::Invited);

        // And we get a preview, the server endpoint was reached
        let preview = client
            .get_room_preview(room_id.into(), Vec::new())
            .await
            .expect("Room preview should be retrieved");

        assert_eq!(invited_room.room_id(), preview.room_id);
    }

    #[async_test]
    async fn test_room_preview_for_left_room_hits_summary_endpoint() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let room_id = TestRoom::Default;

        // Make sure the summary endpoint is called once
        server
            .mock_room_summary()
            .ok(RoomSummaryResponseBuilder::new(room_id))
            .mock_once()
            .mount()
            .await;

        // We create a locally cached left room
        let left_room =
            client.inner.base_client.get_or_create_room(room_id.into(), RoomState::Left);

        // And we get a preview, the server endpoint was reached
        let preview = client
            .get_room_preview(room_id.into(), Vec::new())
            .await
            .expect("Room preview should be retrieved");

        assert_eq!(left_room.room_id(), preview.room_id);
    }

    #[async_test]
    async fn test_room_preview_for_knocked_room_hits_summary_endpoint() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let room_id = TestRoom::Default;

        // Make sure the summary endpoint is called once
        server
            .mock_room_summary()
            .ok(RoomSummaryResponseBuilder::new(room_id))
            .mock_once()
            .mount()
            .await;

        // We create a locally cached knocked room
        let knocked_room =
            client.inner.base_client.get_or_create_room(room_id.into(), RoomState::Knocked);

        // And we get a preview, the server endpoint was reached
        let preview = client
            .get_room_preview(room_id.into(), Vec::new())
            .await
            .expect("Room preview should be retrieved");

        assert_eq!(knocked_room.room_id(), preview.room_id);
    }

    #[async_test]
    async fn test_room_preview_for_joined_room_retrieves_local_room_info() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let room_id = TestRoom::Default;

        // Make sure the summary endpoint is not called
        server
            .mock_room_summary()
            .ok(RoomSummaryResponseBuilder::new(room_id))
            .never()
            .mount()
            .await;

        // We create a locally cached joined room
        let joined_room =
            client.inner.base_client.get_or_create_room(room_id.into(), RoomState::Joined);

        // And we get a preview, no server endpoint was reached
        let preview = client
            .get_room_preview(room_id.into(), Vec::new())
            .await
            .expect("Room preview should be retrieved");

        assert_eq!(joined_room.room_id(), preview.room_id);
    }

    #[async_test]
    async fn test_media_preview_config() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {
                        "media_previews": "private",
                        "invite_avatars": "off"
                    },
                    "type": "m.media_preview_config"
                }));
            })
            .await;

        let (initial_value, stream) =
            client.account().observe_media_preview_config().await.unwrap();

        let initial_value: MediaPreviewConfigEventContent = initial_value.unwrap();
        assert_eq!(initial_value.invite_avatars, Some(InviteAvatars::Off));
        assert_eq!(initial_value.media_previews, Some(MediaPreviews::Private));
        let mut stream = pin!(stream);
        assert_pending!(stream);

        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {
                        "media_previews": "off",
                        "invite_avatars": "on"
                    },
                    "type": "m.media_preview_config"
                }));
            })
            .await;

        assert_next_matches!(
            stream,
            MediaPreviewConfigEventContent {
                media_previews: Some(MediaPreviews::Off),
                invite_avatars: Some(InviteAvatars::On),
                ..
            }
        );
        assert_pending!(stream);
    }

    #[async_test]
    async fn test_unstable_media_preview_config() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {
                        "media_previews": "private",
                        "invite_avatars": "off"
                    },
                    "type": "io.element.msc4278.media_preview_config"
                }));
            })
            .await;

        let (initial_value, stream) =
            client.account().observe_media_preview_config().await.unwrap();

        let initial_value: MediaPreviewConfigEventContent = initial_value.unwrap();
        assert_eq!(initial_value.invite_avatars, Some(InviteAvatars::Off));
        assert_eq!(initial_value.media_previews, Some(MediaPreviews::Private));
        let mut stream = pin!(stream);
        assert_pending!(stream);

        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {
                        "media_previews": "off",
                        "invite_avatars": "on"
                    },
                    "type": "io.element.msc4278.media_preview_config"
                }));
            })
            .await;

        assert_next_matches!(
            stream,
            MediaPreviewConfigEventContent {
                media_previews: Some(MediaPreviews::Off),
                invite_avatars: Some(InviteAvatars::On),
                ..
            }
        );
        assert_pending!(stream);
    }

    #[async_test]
    async fn test_media_preview_config_not_found() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let (initial_value, _) = client.account().observe_media_preview_config().await.unwrap();

        assert!(initial_value.is_none());
    }

    #[async_test]
    async fn test_load_or_fetch_max_upload_size_with_auth_matrix_version() {
        // The default Matrix version we use is 1.11 or higher, so authenticated
        // media is supported.
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        assert!(!client.inner.server_max_upload_size.lock().await.initialized());

        server.mock_authenticated_media_config().ok(uint!(2)).mock_once().mount().await;
        client.load_or_fetch_max_upload_size().await.unwrap();

        assert_eq!(*client.inner.server_max_upload_size.lock().await.get().unwrap(), uint!(2));
    }

    #[async_test]
    async fn test_load_or_fetch_max_upload_size_with_auth_stable_feature() {
        // The server must advertise support for the stable feature for
        // authenticated media support, so we mock the `GET /versions` response.
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().no_server_versions().build().await;

        server
            .mock_versions()
            .with_versions(vec!["v1.7", "v1.8", "v1.9", "v1.10"])
            .with_feature("org.matrix.msc3916.stable", true)
            .ok()
            .named("versions")
            .expect(1)
            .mount()
            .await;

        assert!(!client.inner.server_max_upload_size.lock().await.initialized());

        server.mock_authenticated_media_config().ok(uint!(2)).mock_once().mount().await;
        client.load_or_fetch_max_upload_size().await.unwrap();

        assert_eq!(*client.inner.server_max_upload_size.lock().await.get().unwrap(), uint!(2));
    }

    #[async_test]
    async fn test_load_or_fetch_max_upload_size_no_auth() {
        // The server must not support Matrix 1.11 or higher for unauthenticated
        // media requests, so we mock the `GET /versions` response.
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().no_server_versions().build().await;

        server
            .mock_versions()
            .with_versions(vec!["v1.1"])
            .ok()
            .named("versions")
            .expect(1)
            .mount()
            .await;

        assert!(!client.inner.server_max_upload_size.lock().await.initialized());

        server.mock_media_config().ok(uint!(2)).mock_once().mount().await;
        client.load_or_fetch_max_upload_size().await.unwrap();

        assert_eq!(*client.inner.server_max_upload_size.lock().await.get().unwrap(), uint!(2));
    }

    #[async_test]
    async fn test_uploading_a_too_large_media_file() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_authenticated_media_config().ok(uint!(1)).mock_once().mount().await;
        client.load_or_fetch_max_upload_size().await.unwrap();
        assert_eq!(*client.inner.server_max_upload_size.lock().await.get().unwrap(), uint!(1));

        let data = vec![1, 2];
        let upload_request =
            ruma::api::client::media::create_content::v3::Request::new(data.clone());
        let request = SendRequest {
            client: client.clone(),
            request: upload_request,
            config: None,
            observer: Default::default(),
            replay: true,
            guard: None,
        };
        let media_request = SendMediaUploadRequest::new(request);

        let error = media_request.await.err();
        assert_let!(Some(Error::Media(MediaError::MediaTooLargeToUpload { max, current })) = error);
        assert_eq!(max, uint!(1));
        assert_eq!(current, UInt::new_wrapping(data.len() as u64));
    }

    #[async_test]
    async fn test_dont_ignore_timeout_on_first_sync() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_sync()
            .timeout(Some(Duration::from_secs(30)))
            .ok(|_| {})
            .mock_once()
            .named("sync_with_timeout")
            .mount()
            .await;

        // Call the endpoint once to check the timeout.
        let mut stream = Box::pin(client.sync_stream(SyncSettings::new()).await);

        timeout(Duration::from_secs(1), async {
            stream.next().await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[async_test]
    async fn test_ignore_timeout_on_first_sync() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_sync()
            .timeout(None)
            .ok(|_| {})
            .mock_once()
            .named("sync_no_timeout")
            .mount()
            .await;
        server
            .mock_sync()
            .timeout(Some(Duration::from_secs(30)))
            .ok(|_| {})
            .mock_once()
            .named("sync_with_timeout")
            .mount()
            .await;

        // Call each version of the endpoint once to check the timeouts.
        let mut stream = Box::pin(
            client.sync_stream(SyncSettings::new().ignore_timeout_on_first_sync(true)).await,
        );

        timeout(Duration::from_secs(1), async {
            stream.next().await.unwrap().unwrap();
            stream.next().await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[async_test]
    async fn test_disable_room_invites() {
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{body_json, method, path},
        };

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();

        Mock::given(method("PUT"))
            .and(path(format!(
                "/_matrix/client/v3/user/{user_id}/account_data/m.invite_permission_config"
            )))
            .and(body_json(json!({
                "default_action": "block"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(server.server())
            .await;

        let mut config = InvitePermissionConfigEventContent::new();
        // Set config to block invites.
        config.default_action = Some(InvitePermissionAction::Block);

        // Disables invites.
        client.account().set_invite_permission_config(config).await.unwrap();
    }

    #[async_test]
    async fn test_enable_room_invites() {
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{body_json, method, path},
        };

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();

        Mock::given(method("PUT"))
            .and(path(format!(
                "/_matrix/client/v3/user/{user_id}/account_data/m.invite_permission_config"
            )))
            .and(body_json(json!({})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(server.server())
            .await;
        let mut config = InvitePermissionConfigEventContent::new();
        // Just to be explicit.
        config.default_action = None;

        // Enables invites.
        client.account().set_invite_permission_config(config).await.unwrap();
    }

    #[async_test]
    async fn test_fetch_disabled_invite_permission_config() {
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();

        Mock::given(method("GET"))
            .and(path(format!(
                "/_matrix/client/v3/user/{user_id}/account_data/m.invite_permission_config"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "default_action": "block"
            })))
            .expect(1)
            .mount(server.server())
            .await;

        let config = client.account().fetch_invite_permission_config().await.unwrap();
        // Invites are disabled.
        assert_eq!(config.unwrap().default_action, Some(InvitePermissionAction::Block));
    }

    #[async_test]
    async fn test_fetch_enabled_invite_permission_config() {
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();

        Mock::given(method("GET"))
            .and(path(format!(
                "/_matrix/client/v3/user/{user_id}/account_data/m.invite_permission_config"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(server.server())
            .await;

        let config = client.account().fetch_invite_permission_config().await.unwrap();
        // Invites are enabled.
        assert_eq!(config.unwrap().default_action, None);
    }

    #[async_test]
    async fn test_fetch_missing_invite_permission_config() {
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();

        Mock::given(method("GET"))
            .and(path(format!(
                "/_matrix/client/v3/user/{user_id}/account_data/m.invite_permission_config"
            )))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "errcode": "M_NOT_FOUND",
                "error": "Account data not found"
            })))
            .expect(1)
            .mount(server.server())
            .await;

        let config = client.account().fetch_invite_permission_config().await.unwrap();

        // No config found.
        assert!(config.is_none());
    }

    #[async_test]
    async fn test_get_disabled_invite_permission_config() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {
                        "default_action": "block"
                    },
                    "type": "m.invite_permission_config"
                }));
            })
            .await;

        let config = client.account().get_invite_permission_config().await.unwrap();

        // Invites are disabled.
        assert_eq!(config.unwrap().default_action, Some(InvitePermissionAction::Block));
    }

    #[async_test]
    async fn test_get_enabled_invite_permission_config() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {},
                    "type": "m.invite_permission_config"
                }));
            })
            .await;

        let config = client.account().get_invite_permission_config().await.unwrap();

        assert!(config.is_some());
        // Invites are enabled.
        assert_eq!(config.unwrap().default_action, None);
    }

    #[async_test]
    async fn test_get_invite_permission_config_not_found() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let config = client.account().get_invite_permission_config().await.unwrap();

        // No config found.
        assert!(config.is_none());
    }

    #[async_test]
    async fn test_observe_invite_permission_config() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        // Room invitations are disabled.
        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {
                        "default_action": "block"
                    },
                    "type": "m.invite_permission_config"
                }));
            })
            .await;

        let (initial_value, stream) =
            client.account().observe_invite_permission_config().await.unwrap();

        let initial_value = initial_value.unwrap();
        assert_eq!(initial_value.default_action, Some(InvitePermissionAction::Block));

        let mut stream = pin!(stream);
        assert_pending!(stream);

        // Room invitations are enabled again.
        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {},
                    "type": "m.invite_permission_config"
                }));
            })
            .await;

        assert_next_matches!(
            stream,
            InvitePermissionConfigEventContent { default_action: None, .. }
        );
        assert_pending!(stream);
    }

    #[async_test]
    async fn test_observe_invite_permission_config_after_initial_subscription() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let (initial_value, stream) =
            client.account().observe_invite_permission_config().await.unwrap();

        // No config found.
        assert!(initial_value.is_none());

        let mut stream = pin!(stream);
        assert_pending!(stream);

        // Room invitations are disabled.
        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_custom_global_account_data(json!({
                    "content": {
                        "default_action": "block"
                    },
                    "type": "m.invite_permission_config"
                }));
            })
            .await;

        assert_next_matches!(
            stream,
            InvitePermissionConfigEventContent {
                default_action: Some(InvitePermissionAction::Block),
                ..
            }
        );
        assert_pending!(stream);
    }

    #[async_test]
    async fn test_observe_invite_permission_config_not_found() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let (initial_value, _) = client.account().observe_invite_permission_config().await.unwrap();

        // No config found.
        assert!(initial_value.is_none());
    }

    #[async_test]
    async fn test_get_dm_room_returns_the_room_we_have_with_this_user() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user = User::Carol;

        // When we receive a sync response saying the user is part of a DM.
        let f = EventFactory::new();
        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder
                    .add_joined_room(JoinedRoomBuilder::default().add_state_event(f.member(user)))
                    .add_global_account_data(f.direct().add_user(user, TestRoom::Default));
            })
            .await;

        // Then get_dm_room finds this room
        let found_room = client.get_dm_room(user.into()).expect("DM not found!");
        assert!(found_room.get_member_no_sync(user.into()).await.unwrap().is_some());
    }

    #[async_test]
    async fn test_get_dm_room_still_finds_room_where_participant_is_only_invited() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        // This is the user that is invited.
        let user = User::Carol;

        // When we receive a sync response saying "invited" is invited to a DM
        let f = EventFactory::new().sender(User::Alice);
        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder
                    .add_joined_room(
                        JoinedRoomBuilder::default()
                            .add_state_event(f.member(user).invited(user).display_name("example")),
                    )
                    .add_global_account_data(f.direct().add_user(user, TestRoom::Default));
            })
            .await;

        // Then get_dm_room finds this room
        let found_room = client.get_dm_room(user.into()).expect("DM not found!");
        assert!(found_room.get_member_no_sync(user.into()).await.unwrap().is_some());
    }

    #[async_test]
    async fn test_get_dm_room_still_finds_left_room() {
        // See the discussion in
        // https://github.com/matrix-org/matrix-rust-sdk/issues/2017 and the
        // high-level issue at
        // https://github.com/vector-im/element-x-ios/issues/1077

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user = User::Carol;

        // When we receive a sync response saying "invited" has left a DM
        let f = EventFactory::new().sender(user);
        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder
                    .add_joined_room(
                        JoinedRoomBuilder::default().add_state_event(f.member(user).leave()),
                    )
                    .add_global_account_data(f.direct().add_user(user, TestRoom::Default));
            })
            .await;

        // Then get_dm_room finds this room
        let found_room = client.get_dm_room(user.into()).expect("DM not found!");
        assert!(found_room.get_member_no_sync(user.into()).await.unwrap().is_some());
    }

    #[async_test]
    async fn test_device_exists() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_get_device().ok().expect(1).mount().await;

        assert_matches!(client.device_exists(owned_device_id!("ABCDEF")).await, Ok(true));
    }

    #[async_test]
    async fn test_device_exists_404() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        assert_matches!(client.device_exists(owned_device_id!("ABCDEF")).await, Ok(false));
    }

    #[async_test]
    async fn test_device_exists_500() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_get_device().error500().expect(1).mount().await;

        assert_matches!(client.device_exists(owned_device_id!("ABCDEF")).await, Err(_));
    }

    #[async_test]
    async fn test_fetching_well_known_with_homeserver_url() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        server.mock_well_known().ok().mount().await;

        assert_matches!(client.fetch_client_well_known().await, Some(_));
    }

    #[async_test]
    async fn test_fetching_well_known_with_server_name() {
        let server = MatrixMockServer::new().await;
        let server_name = ServerName::parse(server.server().address().to_string()).unwrap();

        server.mock_well_known().ok().mount().await;

        let client = MockClientBuilder::new(None)
            .on_builder(|builder| builder.insecure_server_name_no_tls(&server_name))
            .build()
            .await;

        assert_matches!(client.fetch_client_well_known().await, Some(_));
    }

    #[async_test]
    async fn test_fetching_well_known_with_domain_part_of_user_id() {
        let server = MatrixMockServer::new().await;
        server.mock_well_known().ok().mount().await;

        let user_id =
            UserId::parse(format!("@user:{}", server.server().address())).expect("Invalid user id");
        let client = MockClientBuilder::new(None)
            .logged_in_with_token("A_TOKEN".to_owned(), user_id, owned_device_id!("ABCDEF"))
            .build()
            .await;

        assert_matches!(client.fetch_client_well_known().await, Some(_));
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_syncing_one_time_key_counts_updates() -> Result<()> {
        use wiremock::ResponseTemplate;

        macro_rules! assert_key_count {
            ($client: ident, $count:literal) => {{
                let machine = $client.olm_machine().await;
                let uploaded_key_counts =
                    machine.as_ref().unwrap().uploaded_key_count().await.unwrap();
                assert_eq!(uploaded_key_counts, $count)
            }};
        }

        macro_rules! sync_with_key_count {
            ($client: ident, $server:ident, $count:literal) => {
                let count = Some($count);
                sync_with_key_count!($client, $server, count);
            };
            ($client: ident, $server:ident, $count:ident) => {{
                use rand::RngExt as _;

                let next_batch: String = rand::rng()
                    .sample_iter(&rand::distr::Alphanumeric)
                    .take(16)
                    .map(char::from)
                    .collect();

                let count: Option<u32> = $count;

                let template = if let Some(count) = count {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "next_batch": next_batch,
                        "rooms": {"leave": {}, "join": {}, "invite": {}},
                        "device_lists": {
                          "changed": [],
                          "left": [],
                        },
                        "device_one_time_keys_count": {
                          "signed_curve25519": count
                        },
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "next_batch": next_batch,
                        "rooms": {"leave": {}, "join": {}, "invite": {}},
                        "device_lists": {
                          "changed": [],
                          "left": [],
                        },
                        "device_one_time_keys_count": {},
                    }))
                };

                let _sync_mock_guard = $server.mock_sync().respond_with(template).mount_as_scoped().await;
                $client.sync_once(Default::default()).await?;
            }}
        }

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_upload_keys().ok_with_signed_curve_key_count(50).mock_once().mount().await;

        // In the beginning there were no uploaded keys.
        assert_key_count!(client, 0);

        // The first sync will upload 50 one-time keys.
        sync_with_key_count!(client, server, 50);
        assert_key_count!(client, 50);

        // Syncing with a key count, will update the key count.
        sync_with_key_count!(client, server, 10);
        assert_key_count!(client, 10);

        // Syncing with no key count will set the key count to zero.
        sync_with_key_count!(client, server, None);
        assert_key_count!(client, 0);

        Ok(())
    }

    #[async_test]
    async fn test_fetch_retention_configuration() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_get_retention_configuration().ok_empty().mock_once().mount().await;

        let response = client.fetch_retention_configuration().await;
        assert!(response.is_ok());
        let response = response.unwrap().unwrap();
        assert!(response.policies.is_empty());
        assert!(response.limits.max_lifetime.is_none());
        assert!(response.limits.min_lifetime.is_none());
    }

    #[async_test]
    async fn test_retention_configuration_is_cached_and_observable() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let mut subscriber = client.subscribe_to_retention_configuration();
        assert!(subscriber.get().is_none());

        server
            .mock_get_retention_configuration()
            .ok_empty()
            // Only the first call hits the network, the second one uses the cache.
            .mock_once()
            .mount()
            .await;

        client.retention_configuration().await.unwrap();

        assert_next_matches!(subscriber, Some(cached) => {
            assert!(!cached.has_expired_after(super::RETENTION_CONFIGURATION_TTL));
        });

        client.retention_configuration().await.unwrap();
        assert_pending!(subscriber);
    }

    #[async_test]
    async fn test_retention_configuration_is_persisted() {
        let server = MatrixMockServer::new().await;
        let memory_store = Arc::new(MemoryStore::new());
        let build_client = || {
            server
                .client_builder()
                .on_builder(|builder| {
                    builder.store_config(
                        StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                            .state_store(memory_store.clone()),
                    )
                })
                .build()
        };

        {
            let _guard = server
                .mock_get_retention_configuration()
                .ok(
                    BTreeMap::from([(
                        RoomIdOrAllRooms::AllRooms,
                        RoomRetentionEventContent::new()
                            .at_most(Duration::from_secs(24 * 60 * 60))
                            .unwrap(),
                    )]),
                    RetentionLimits::default(),
                )
                .mock_once()
                .mount_as_scoped()
                .await;

            let client = build_client().await;
            assert!(client.subscribe_to_retention_configuration().get().is_none());
            client.fetch_retention_configuration().await.unwrap();
        }

        // A new client using the same store gets the persisted value, without
        // any request to the homeserver.
        let client = build_client().await;

        let cached = client
            .subscribe_to_retention_configuration()
            .get()
            .expect("the retention configuration should have been loaded from the store");
        assert_eq!(cached.data().policies.len(), 1);

        let config = client.retention_configuration().await.unwrap().unwrap();
        assert_eq!(config.policies.len(), 1);
    }

    #[async_test]
    async fn test_retention_configuration_falls_back_to_stale_value() {
        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| builder.request_config(RequestConfig::new().disable_retry()))
            .build()
            .await;

        {
            let _guard = server
                .mock_get_retention_configuration()
                .ok(
                    BTreeMap::from([(
                        RoomIdOrAllRooms::AllRooms,
                        RoomRetentionEventContent::new()
                            .at_most(Duration::from_secs(24 * 60 * 60))
                            .unwrap(),
                    )]),
                    RetentionLimits::default(),
                )
                .mock_once()
                .mount_as_scoped()
                .await;

            client.fetch_retention_configuration().await.unwrap();
        }

        // Expire the cached value.
        let mut cached = client.inner.caches.retention_configuration.get().unwrap();
        cached.expire();
        client.inner.caches.retention_configuration.set(Some(cached));

        // The homeserver is unreachable: the stale value is returned.
        {
            let _guard = server
                .mock_get_retention_configuration()
                .error500()
                .mock_once()
                .mount_as_scoped()
                .await;

            let config = client.retention_configuration().await.unwrap().unwrap();
            assert_eq!(config.policies.len(), 1);
        }

        // The homeserver doesn't implement the endpoint: `None` is returned,
        // even though a stale value is cached.
        {
            let _guard = server
                .mock_get_retention_configuration()
                .error_unrecognized()
                .mock_once()
                .mount_as_scoped()
                .await;

            let config = client.retention_configuration().await.unwrap();
            assert!(config.is_none());
        }
    }

    #[async_test]
    async fn test_find_expired_events() {
        const ONE_DAY_MS: u64 = 24 * 60 * 60 * 1000;
        let now = MilliSecondsSinceUnixEpoch(UInt::new(ONE_DAY_MS * 10).unwrap()); // 10 days.
        let now_ms = u64::from(now.get());

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        // A room with a 1 day `max_lifetime`, and a room without a policy.
        let room_with_retention = room_id!("!with_retention:b.c");
        let room_without_retention = room_id!("!without_retention:b.c");
        let f = EventFactory::new().sender(user_id!("@alice:b.c"));

        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_with_retention).add_state_event(
                    f.event(
                        RoomRetentionEventContent::new()
                            .at_most(Duration::from_millis(ONE_DAY_MS))
                            .unwrap(),
                    )
                    .state_key(""),
                ),
            )
            .await;
        server.sync_joined_room(&client, room_without_retention).await;

        // Save some events in the event cache store.
        {
            let store = match client.event_cache_store().lock().await.unwrap() {
                MappedCrossProcessLockState::Clean(store)
                | MappedCrossProcessLockState::Dirty(store) => store,
            };

            for (room_id, event) in [
                // Expired.
                (
                    room_with_retention,
                    f.text_msg("old")
                        .event_id(event_id!("$old"))
                        .server_ts(now_ms - 2 * ONE_DAY_MS)
                        .into_event(),
                ),
                // Not expired yet.
                (
                    room_with_retention,
                    f.text_msg("recent")
                        .event_id(event_id!("$recent"))
                        .server_ts(now_ms - ONE_DAY_MS / 2)
                        .into_event(),
                ),
                // Expired, but it's a state event.
                (
                    room_with_retention,
                    f.room_name("old name")
                        .event_id(event_id!("$old_state"))
                        .server_ts(now_ms - 2 * ONE_DAY_MS)
                        .into_event(),
                ),
                // No retention policy in this room.
                (
                    room_without_retention,
                    f.text_msg("old")
                        .event_id(event_id!("$old_no_retention"))
                        .server_ts(now_ms - 2 * ONE_DAY_MS)
                        .into_event(),
                ),
            ] {
                store.save_event(room_id, event).await.unwrap();
            }
        }

        // The homeserver doesn't implement MSC1763: nothing expires.
        {
            let _guard = server
                .mock_get_retention_configuration()
                .error_unrecognized()
                .mock_once()
                .mount_as_scoped()
                .await;

            assert!(client.find_expired_events(now).await.unwrap().is_empty());
        }

        // The homeserver implements MSC1763 without policies or limits: the
        // room state events apply.
        {
            client.clear_retention_configuration();

            let _guard = server
                .mock_get_retention_configuration()
                .ok_empty()
                .mock_once()
                .mount_as_scoped()
                .await;

            let expired = client.find_expired_events(now).await.unwrap();
            assert_eq!(expired, vec![event_id!("$old").to_owned()]);
        }

        // A server default policy applies to the room without a policy too.
        {
            client.clear_retention_configuration();

            let _guard = server
                .mock_get_retention_configuration()
                .ok(
                    BTreeMap::from([(
                        RoomIdOrAllRooms::AllRooms,
                        RoomRetentionEventContent::new()
                            .at_most(Duration::from_millis(ONE_DAY_MS))
                            .unwrap(),
                    )]),
                    RetentionLimits::default(),
                )
                .mock_once()
                .mount_as_scoped()
                .await;

            let mut expired = client.find_expired_events(now).await.unwrap();
            expired.sort();
            assert_eq!(
                expired,
                vec![event_id!("$old").to_owned(), event_id!("$old_no_retention").to_owned()]
            );
        }

        // Server limits + a room retention policy are combined: the room
        // retention one is clamped to the server limits.
        {
            client.clear_retention_configuration();

            // The retention policy of the room_with_retention is 1 day, but the
            // server limit says the max lifetime can be at most 1 minute, so
            // its effective max lifetime is 1 minute.
            //
            // On the other hand, there is no default policy, so no retention is
            // applied to room_without_retention.
            let max_lifetime_limit = Duration::from_mins(1);
            let _guard = server
                .mock_get_retention_configuration()
                .ok(
                    BTreeMap::default(),
                    RetentionLimits::new(
                        None,
                        Some(
                            LifetimeLimits::from_range(Duration::ZERO..max_lifetime_limit).unwrap(),
                        ),
                    ),
                )
                .mock_once()
                .mount_as_scoped()
                .await;

            let mut expired = client.find_expired_events(now).await.unwrap();
            expired.sort();
            assert_eq!(
                expired,
                vec![event_id!("$old").to_owned(), event_id!("$recent").to_owned()]
            );
        }

        // Other errors are propagated.
        {
            client.clear_retention_configuration();

            let _guard =
                server.mock_get_retention_configuration().error500().mount_as_scoped().await;

            client.find_expired_events(now).await.unwrap_err();
        }
    }

    #[async_test]
    async fn test_wait_for_sync() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let num_syncs = AtomicU32::new(0);

        assert_eq!(num_syncs.load(Ordering::SeqCst), 0);

        // Spawn a task that waits for 2 syncs in the background.
        let client_clone = client.clone();
        let task = spawn(async move {
            client_clone.wait_for_sync().await;
            client_clone.wait_for_sync().await;
        });

        // Sync once,
        server
            .mock_sync()
            .ok_and_run(&client, |_| {
                num_syncs.fetch_add(1, Ordering::SeqCst);
            })
            .await;

        assert_eq!(num_syncs.load(Ordering::SeqCst), 1);

        // Sync twice,
        server
            .mock_sync()
            .ok_and_run(&client, |_| {
                num_syncs.fetch_add(1, Ordering::SeqCst);
            })
            .await;

        assert_eq!(num_syncs.load(Ordering::SeqCst), 2);

        // The two waits should have completed by now!
        timeout(Duration::from_secs(1), task)
            .await
            .expect("no timeout")
            .expect("task didn't panick");
    }

    #[async_test]
    async fn test_observe_total_unread_notifications() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let f = EventFactory::new();

        let set_num_notifications = async |room: &crate::Room, num: u64| {
            room.update_room_info(|mut room_info| {
                room_info.set_read_receipts(ReadReceipts {
                    num_notifications: num,
                    ..Default::default()
                });
                (room_info, RoomInfoNotableUpdateReasons::READ_RECEIPT)
            })
            .await;
        };

        let room = server.sync_default_joined_room(&client).await;
        set_num_notifications(&room, 1).await;

        let min_interval = Duration::from_millis(100);
        let mut stream = pin!(client.observe_total_unread_notifications(min_interval));

        // The current value is emitted right away when subscribing.
        assert_next_eq_with_timeout!(stream, 1);
        assert_pending!(stream);

        // Several updates in a short amount of time are coalesced, and only the
        // latest value is emitted, once the interval is over.
        set_num_notifications(&room, 3).await;
        set_num_notifications(&room, 5).await;

        assert_next_eq_with_timeout!(stream, 5, 300 ms);
        assert_pending!(stream);

        // An update that doesn't change the total doesn't emit a new value.
        set_num_notifications(&room, 5).await;
        assert!(timeout(min_interval * 3, stream.next()).await.is_err());

        // Marking another room as unread adds one to the total.
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(TestRoom::V12).add_account_data(f.marked_unread(true)),
            )
            .await;

        assert_next_eq_with_timeout!(stream, 6, 300 ms);
        assert_pending!(stream);

        // Changed for Dirac: more updates than the stream can fall behind are
        // no end of it.
        for num in 0..600 {
            set_num_notifications(&room, num).await;
        }
        assert_next_eq_with_timeout!(stream, 600, 300 ms);
        set_num_notifications(&room, 7).await;
        assert_next_eq_with_timeout!(stream, 8, 300 ms);
    }

    /// Makes the store of the rooms that must be encrypted fail, or work.
    fn encryption_store_fails(client: &Client, fails: bool) {
        client.locks().encryption_store_fails.store(fails, Ordering::SeqCst);
    }

    // Changed for Dirac: a store that cannot be read for the rooms that must
    // be encrypted is not taken as empty: nothing goes in plaintext until it
    // can be read, and then it does.
    #[async_test]
    async fn test_an_unreadable_protection_store_holds_plaintext() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;

        encryption_store_fails(&client, true);
        let decided = room.encryption_state_for_sending().await;
        assert!(
            matches!(decided, Err(Error::EncryptionHeld(crate::EncryptionHold::Storage))),
            "{decided:?}"
        );

        encryption_store_fails(&client, false);
        assert!(!room.encryption_state_for_sending().await.unwrap().is_encrypted());
    }

    // Changed for Dirac: when the store cannot keep that a room must be
    // encrypted, the caller hears of it, the room is held in memory, and the
    // store gets it once it works again; other rooms are not held by it.
    #[async_test]
    async fn test_a_store_that_cannot_keep_a_requirement_holds_that_room() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        assert!(!room.encryption_state_for_sending().await.unwrap().is_encrypted());

        encryption_store_fails(&client, true);
        let other = ruma::owned_room_id!("!other:example.org");
        client.require_room_encryption(&other).await.unwrap_err();
        assert!(client.requires_room_encryption(&other));

        encryption_store_fails(&client, false);
        assert!(!room.encryption_state_for_sending().await.unwrap().is_encrypted());
        assert!(client.requires_room_encryption(&other));
        let key = [b"dirac.room_encryption.".as_slice(), other.as_bytes()].concat();
        let kept = client.state_store().get_custom_value(&key).await.unwrap().unwrap();
        let kept: serde_json::Value = serde_json::from_slice(&kept).unwrap();
        assert_eq!(kept["required"], true);
    }

    // Changed for Dirac: a room created encrypted when the store cannot keep
    // that it must be encrypted is not reported created: memory holds it,
    // and its sends wait for the store, then for its encryption, never in
    // plaintext.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_an_encrypted_room_whose_requirement_is_not_stored_is_held_in_memory() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = ruma::owned_room_id!("!made:example.org");
        server
            .mock_create_room()
            .ok_json(serde_json::json!({ "room_id": room_id }))
            .mock_once()
            .mount()
            .await;
        server.mock_room_state_encryption().plain().mount().await;
        encryption_store_fails(&client, true);
        let mut request = ruma::api::client::room::create_room::v3::Request::new();
        request.initial_state = vec![
            ruma::events::InitialStateEvent::with_empty_state_key(
                ruma::events::room::encryption::RoomEncryptionEventContent::with_recommended_defaults(),
            )
            .to_raw_any(),
        ];
        client.create_room(request).await.unwrap_err();
        assert!(client.requires_room_encryption(&room_id));
        let room = server.sync_joined_room(&client, room_id.clone()).await;
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Storage))
        ));
        encryption_store_fails(&client, false);
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
    }

    // Changed for Dirac: a write of a room's encryption is not sent when the
    // store cannot keep that it is on its way; the room must be encrypted
    // from then on all the same.
    #[async_test]
    async fn test_an_encryption_write_does_not_start_unless_the_store_keeps_it() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        server.mock_set_room_state_encryption().ok(ruma::event_id!("$1")).never().mount().await;
        assert!(!room.encryption_state_for_sending().await.unwrap().is_encrypted());

        encryption_store_fails(&client, true);
        room.enable_encryption().await.unwrap_err();
        assert!(client.requires_room_encryption(room.room_id()));
        encryption_store_fails(&client, false);
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
    }

    // Changed for Dirac: what older versions kept is taken over at the first
    // start: their room records and their list of rooms require encryption,
    // a write that was on its way is kept and finished, their list of
    // encrypted creations is left as it is, and a send they wedged for
    // encryption goes back to its queue, to be decided again.
    #[cfg(feature = "sqlite")]
    #[async_test]
    async fn test_the_records_of_older_versions_are_taken_over() {
        use matrix_sdk_base::store::{
            QueueWedgeError, QueuedRequestKind, SerializableEventContent,
        };
        use ruma::events::{AnyMessageLikeEventContent, room::message::RoomMessageEventContent};

        let dir = tempfile::tempdir().unwrap();
        let server = MatrixMockServer::new().await;
        let listed = ruma::owned_room_id!("!listed:example.org");
        let writing = ruma::owned_room_id!("!writing:example.org");
        let queued = ruma::owned_room_id!("!queued:example.org");
        let room_key =
            |room_id: &RoomId| [b"dirac.room_encryption.".as_slice(), room_id.as_bytes()].concat();
        let creates = br#"[{"id":"x","known":[]}]"#.to_vec();
        let txn = ruma::TransactionId::new();
        let worded = ruma::owned_room_id!("!worded:example.org");
        let worded_txn = ruma::TransactionId::new();
        let raw_state = ruma::owned_room_id!("!rawstate:example.org");
        {
            let client = server
                .client_builder()
                .on_builder(|builder| builder.sqlite_store(dir.path(), None))
                .build()
                .await;
            let store = client.state_store();
            // One entry of the older list cannot be read: the others count.
            store
                .set_custom_value(
                    b"dirac.expected_room_encryption",
                    serde_json::to_vec(&serde_json::json!([listed, 42])).unwrap(),
                )
                .await
                .unwrap();
            // A room whose state holds an encryption event its info kept out,
            // as older versions did with a redacted one.
            server.sync_joined_room(&client, raw_state.clone()).await;
            let mut changes = matrix_sdk_base::StateChanges::default();
            changes
                .state
                .entry(raw_state.clone())
                .or_default()
                .entry(ruma::events::StateEventType::RoomEncryption)
                .or_default()
                .insert(
                    String::new(),
                    ruma::serde::Raw::new(&serde_json::json!({
                        "type": "m.room.encryption", "state_key": "", "content": {},
                        "event_id": "$e", "sender": "@a:example.org", "origin_server_ts": 1,
                    }))
                    .unwrap()
                    .cast_unchecked(),
                );
            store.save_changes(&changes).await.unwrap();
            store
                .set_custom_value(
                    &room_key(&writing),
                    br#"{"intent":"write","content":{"algorithm":"m.megolm.v1.aes-sha2"}}"#
                        .to_vec(),
                )
                .await
                .unwrap();
            store.set_custom_value(b"dirac.encrypted_creates", creates.clone()).await.unwrap();
            let content = SerializableEventContent::new(&AnyMessageLikeEventContent::RoomMessage(
                RoomMessageEventContent::text_plain("held"),
            ))
            .unwrap();
            store
                .save_send_queue_request(
                    &queued,
                    txn.clone(),
                    ruma::MilliSecondsSinceUnixEpoch::now(),
                    QueuedRequestKind::from(content),
                    0,
                )
                .await
                .unwrap();
            store
                .update_send_queue_request_status(
                    &queued,
                    &txn,
                    Some(QueueWedgeError::EncryptionHeld { hold: crate::EncryptionHold::Waiting }),
                )
                .await
                .unwrap();
            // An even older version wedged it as text.
            let content = SerializableEventContent::new(&AnyMessageLikeEventContent::RoomMessage(
                RoomMessageEventContent::text_plain("worded"),
            ))
            .unwrap();
            store
                .save_send_queue_request(
                    &worded,
                    worded_txn.clone(),
                    ruma::MilliSecondsSinceUnixEpoch::now(),
                    QueuedRequestKind::from(content),
                    0,
                )
                .await
                .unwrap();
            store
                .update_send_queue_request_status(
                    &worded,
                    &worded_txn,
                    Some(QueueWedgeError::GenericApiError {
                        msg: "the room's encryption is not on: encryption was being turned on"
                            .to_owned(),
                    }),
                )
                .await
                .unwrap();
        }

        let client = server
            .client_builder()
            .on_builder(|builder| builder.sqlite_store(dir.path(), None))
            .build()
            .await;
        server.sync_joined_room(&client, writing.clone()).await;
        client.prepare_encryption_protection().await.unwrap();
        let store = client.state_store();
        assert!(store.get_custom_value(b"dirac.expected_room_encryption").await.unwrap().is_none());
        // Older records of encrypted creations name no room: removed.
        let _ = creates;
        assert!(store.get_custom_value(b"dirac.encrypted_creates").await.unwrap().is_none());
        for room_id in [&listed, &writing, &raw_state] {
            let kept = store.get_custom_value(&room_key(room_id)).await.unwrap().unwrap();
            let kept: serde_json::Value = serde_json::from_slice(&kept).unwrap();
            assert_eq!(kept["v"], 2);
            assert_eq!(kept["required"], true);
        }
        assert_eq!(client.rooms_with_encryption_writes().await.unwrap(), vec![writing.clone()]);
        // The held sends stay held until they are released, so that a move
        // of one of them can cancel it first; the cancelled one is gone, the
        // other is decided again.
        for room_id in [&queued, &worded] {
            let requests = store.load_send_queue_requests(room_id).await.unwrap();
            assert!(requests[0].error.is_some(), "{room_id}");
        }
        store.remove_send_queue_request(&worded, &worded_txn).await.unwrap();
        assert!(client.release_rows_held_by_older_versions().await.unwrap());
        let requests = store.load_send_queue_requests(&queued).await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].error.is_none());
        assert!(store.load_send_queue_requests(&worded).await.unwrap().is_empty());
        assert!(!client.release_rows_held_by_older_versions().await.unwrap());
    }
}

/// Changed for Dirac: how far the sync responses have been taken in
/// ([`Client::sync_applied`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncApplied {
    /// How many responses were taken in whole so far, recovered ones
    /// included.
    pub applied: u64,
    /// How many responses are being taken in now: the room infos may hold
    /// one the event cache does not hold yet.
    pub applying: u32,
    /// How many responses the stores hold but the event cache does not hold
    /// in whole (taking them in failed or was cancelled part-way, a failed
    /// save of the receipts' counts included). The client gives the event
    /// cache their room updates again before the next response; until then
    /// the stores and the event cache disagree.
    pub unrecovered: u32,
}

impl SyncApplied {
    /// Whether every response taken in so far is held in whole, by the
    /// stores and the event cache alike.
    pub fn settled(&self) -> bool {
        self.applying == 0 && self.unrecovered == 0
    }
}

/// Changed for Dirac: a sync response being taken in. Only
/// [`ApplyingSync::commit`] marks it applied. Dropped without it, the
/// response is not applied; if the stores already held it
/// ([`ApplyingSync::stored`]), its room updates are kept to be given to the
/// event cache again.
#[derive(Debug)]
pub struct ApplyingSync {
    sender: watch::Sender<SyncApplied>,
    unrecovered: Arc<StdMutex<std::collections::VecDeque<RoomUpdates>>>,
    stored: Option<RoomUpdates>,
    committed: bool,
    /// Released after the state is sent, so that a reader that gets the
    /// lease next reads the state this response left.
    _lease: tokio::sync::OwnedRwLockWriteGuard<()>,
}

/// Changed for Dirac: what the sync responses applied, held
/// ([`Client::hold_applied_sync`]): no response starts being taken in while
/// this lives.
#[derive(Debug)]
pub struct AppliedSync {
    /// The state as of the hold.
    pub state: SyncApplied,
    _lease: tokio::sync::OwnedRwLockReadGuard<()>,
}

impl ApplyingSync {
    /// The stores hold the response from here on; these are its room updates
    /// for the event cache.
    pub(crate) fn stored(&mut self, rooms: &RoomUpdates) {
        self.stored = Some(rooms.clone());
    }

    /// The response is taken in whole: the stores and the event cache hold
    /// it.
    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ApplyingSync {
    fn drop(&mut self) {
        let stored = self.stored.take();
        let committed = self.committed;
        if !committed && let Some(rooms) = stored {
            self.unrecovered.lock().unwrap().push_back(rooms);
            self.sender.send_modify(|state| {
                state.applying = state.applying.saturating_sub(1);
                state.unrecovered += 1;
            });
            return;
        }
        self.sender.send_modify(|state| {
            state.applying = state.applying.saturating_sub(1);
            if committed {
                state.applied += 1;
            }
        });
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod own_membership_tests {
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    use matrix_sdk_base::{MembershipDoubt, RequestedRequiredStates, RoomState, ServerMembership};
    use matrix_sdk_test::async_test;
    use ruma::{
        api::client::sync::sync_events::msc4186 as http, owned_room_id, presence::PresenceState,
        room_id, serde::Raw,
    };
    use serde_json::{Value, json};
    use tokio::sync::Notify;
    use wiremock::{
        Mock, Request, ResponseTemplate,
        matchers::{method, path, path_regex, query_param},
    };

    use crate::test_utils::mocks::MatrixMockServer;

    const ME: &str = "@example:localhost";

    fn member(event_id: &str, membership: &str, sender: &str) -> Value {
        json!({
            "type": "m.room.member",
            "sender": sender,
            "state_key": ME,
            "event_id": event_id,
            "origin_server_ts": 1,
            "content": { "membership": membership },
        })
    }

    const STATE_PATH: &str = r"^/_matrix/client/v3/rooms/[^/]+/state/m\.room\.member/.+$";
    const SLIDING_SYNC_PATH: &str = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";

    fn not_shown(status: u16) -> (u16, Value) {
        (status, json!({ "errcode": "M_NOT_FOUND", "error": "not shown" }))
    }

    /// Answers the read of the account's own member event with `state`, and
    /// each sliding sync with `room` as the one room in it, if any. Keeps the
    /// query and body of each sliding sync. A classic `/sync` fails the test.
    async fn answer_questions(
        server: &MatrixMockServer,
        state: (u16, Value),
        room: Option<Value>,
    ) -> Arc<Mutex<Vec<(String, Value)>>> {
        answer_questions_listed(server, state, room, false).await
    }

    /// [`answer_questions`], with the hall on the homeserver's list of
    /// joined rooms or not.
    async fn answer_questions_listed(
        server: &MatrixMockServer,
        state: (u16, Value),
        room: Option<Value>,
        listed: bool,
    ) -> Arc<Mutex<Vec<(String, Value)>>> {
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/sync"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(server.server())
            .await;
        let joined = if listed { json!(["!hall:localhost"]) } else { json!([]) };
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/joined_rooms"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "joined_rooms": joined })),
            )
            .mount(server.server())
            .await;
        Mock::given(method("GET"))
            .and(path_regex(STATE_PATH))
            .and(query_param("format", "event"))
            .respond_with(ResponseTemplate::new(state.0).set_body_json(state.1))
            .mount(server.server())
            .await;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        Mock::given(method("POST"))
            .and(path(SLIDING_SYNC_PATH))
            .respond_with(move |request: &Request| {
                seen.lock().unwrap().push((
                    request.url.query().unwrap_or_default().to_owned(),
                    serde_json::from_slice(&request.body).unwrap(),
                ));
                let rooms = room
                    .clone()
                    .map(|room| json!({ "!hall:localhost": room }))
                    .unwrap_or_else(|| json!({}));
                ResponseTemplate::new(200).set_body_json(json!({ "pos": "0", "rooms": rooms }))
            })
            .mount(server.server())
            .await;
        requests
    }

    fn event_id(raw: &Option<Raw<ruma::events::AnySyncStateEvent>>) -> String {
        raw.as_ref()
            .and_then(|raw| raw.get_field::<String>("event_id").ok().flatten())
            .unwrap_or_default()
    }

    fn shown(said: ServerMembership) -> String {
        match said {
            ServerMembership::Joined(event) => format!("joined {}", event_id(&event)),
            ServerMembership::Invited(events) => format!("invited {}", events.len()),
            ServerMembership::Knocked(events) => format!("knocked {}", events.len()),
            ServerMembership::Left(event) => format!("left {}", event_id(&event)),
            ServerMembership::Banned(event) => format!("banned {}", event_id(&event)),
            ServerMembership::None => "none".to_owned(),
        }
    }

    fn stripped(membership: &str) -> Value {
        json!({ "invite_state": [
            { "type": "m.room.name", "sender": "@frank:localhost", "state_key": "",
              "content": { "name": "Hall" } },
            { "type": "m.room.member", "sender": ME, "state_key": ME,
              "content": { "membership": membership } },
        ] })
    }

    #[async_test]
    async fn test_each_answer_is_read() {
        let message = json!({
            "type": "m.room.message", "sender": "@frank:localhost",
            "event_id": "$m", "origin_server_ts": 2,
            "content": { "msgtype": "m.text", "body": "hi" },
        });
        let cases = [
            // The account's own member event, read on its own: a joined room
            // anywhere, a left room on Synapse, a banned one on Tuwunel.
            ((200, member("$join", "join", ME)), None, false, "joined $join"),
            ((200, member("$kick", "leave", "@frank:localhost")), None, false, "left $kick"),
            ((200, member("$ban", "ban", "@frank:localhost")), None, false, "banned $ban"),
            // Not shown: the sliding sync of the room says.
            (not_shown(403), Some(stripped("invite")), false, "invited 2"),
            (not_shown(404), Some(stripped("knock")), false, "knocked 2"),
            // Synapse shows a world-readable room's state to the invited.
            (
                (200, member("$invite", "invite", "@frank:localhost")),
                Some(stripped("invite")),
                false,
                "invited 2",
            ),
            (
                not_shown(403),
                Some(json!({ "required_state": [member("$ban", "ban", "@frank:localhost")] })),
                false,
                "banned $ban",
            ),
            (
                not_shown(404),
                Some(json!({ "required_state": [member("$join", "join", ME)] })),
                true,
                "joined $join",
            ),
            // The room's state, never its timeline: a leave from a losing
            // fork in the timeline leaves the resolved join standing, and
            // the other way round.
            (
                not_shown(404),
                Some(json!({
                    "required_state": [member("$join", "join", ME)],
                    "timeline": [member("$fork", "leave", "@frank:localhost")],
                })),
                true,
                "joined $join",
            ),
            (
                not_shown(404),
                Some(json!({
                    "required_state": [member("$kick", "leave", "@frank:localhost")],
                    "timeline": [member("$old", "join", ME)],
                })),
                false,
                "left $kick",
            ),
            // Continuwuity: a joined room served without its member state,
            // and on the list of joined rooms.
            (not_shown(404), Some(json!({ "timeline": [message.clone()] })), true, "joined "),
            // Continuwuity: neither in the room, invited, nor knocking.
            (not_shown(404), None, false, "left "),
            // Another account's event is no answer.
            ((200, json!({ "membership": "join" })), None, false, "left "),
            // Not served, but listed as joined (Continuwuity can leave a
            // joined room out when it cannot read its timeline): joined.
            (not_shown(404), None, true, "joined "),
        ];
        for (state, room, listed, expected) in cases {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;
            answer_questions_listed(&server, state, room, listed).await;
            let said = client.ask_own_membership(room_id!("!hall:localhost")).await.unwrap();
            assert_eq!(shown(said), expected);
        }
    }

    #[async_test]
    async fn test_a_room_served_without_the_accounts_membership_is_never_taken_for_a_join() {
        // Tuwunel serves a banned account's room with `membership: ban`
        // (which the response type leaves out) and, when it cannot read the
        // ban, without it; the room is not on the list of joined rooms. No
        // answer settles it: the question fails, and the room stays as it is.
        let message = json!({
            "type": "m.room.message", "sender": "@frank:localhost",
            "event_id": "$m", "origin_server_ts": 2,
            "content": { "msgtype": "m.text", "body": "hi" },
        });
        let banned_without_event = json!({ "membership": "ban", "timeline": [message] });
        let only_in_timeline =
            json!({ "timeline": [member("$join", "join", ME)], "required_state": [] });
        for room in [banned_without_event, only_in_timeline] {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;
            answer_questions_listed(&server, not_shown(404), Some(room.clone()), false).await;
            client
                .ask_own_membership(room_id!("!hall:localhost"))
                .await
                .expect_err(&format!("{room}"));
        }
    }

    #[async_test]
    async fn test_a_refusal_that_is_not_about_the_room_fails_the_question() {
        let limit = || json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "slow down" });
        let cases = [
            ((500, json!({ "errcode": "M_UNKNOWN", "error": "down" })), 200),
            ((429, limit()), 200),
            ((403, limit()), 200),
            (not_shown(404), 500),
            (not_shown(404), 429),
            // The list of joined rooms fails or is limited: nothing settles.
            (not_shown(404), 1500),
            (not_shown(404), 1429),
        ];
        for (state, sliding) in cases {
            let (sliding, joined) =
                if sliding > 1000 { (200, sliding - 1000) } else { (sliding, 200) };
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;
            Mock::given(method("GET"))
                .and(path_regex(STATE_PATH))
                .respond_with(ResponseTemplate::new(state.0).set_body_json(state.1.clone()))
                .mount(server.server())
                .await;
            Mock::given(method("POST"))
                .and(path(SLIDING_SYNC_PATH))
                .respond_with(ResponseTemplate::new(sliding).set_body_json(if sliding == 200 {
                    json!({ "pos": "0" })
                } else {
                    limit()
                }))
                .mount(server.server())
                .await;
            Mock::given(method("GET"))
                .and(path("/_matrix/client/v3/joined_rooms"))
                .respond_with(ResponseTemplate::new(joined).set_body_json(if joined == 200 {
                    json!({ "joined_rooms": [] })
                } else {
                    limit()
                }))
                .mount(server.server())
                .await;
            client
                .ask_own_membership(room_id!("!hall:localhost"))
                .await
                .expect_err(&format!("{state:?} then {sliding}, list {joined}"));
        }
    }

    #[async_test]
    async fn test_asking_takes_nothing_queued_for_the_device() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        client.set_presence(PresenceState::Unavailable, None, false).await.unwrap();
        let requests = answer_questions(&server, not_shown(404), None).await;

        let hall = room_id!("!hall:localhost");
        client.ask_own_membership(hall).await.unwrap();
        client.ask_own_membership(hall).await.unwrap();

        let requests = requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        for (query, body) in requests {
            let params: Vec<(String, String)> =
                url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
            let get = |key: &str| params.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
            assert_eq!(get("set_presence").as_deref(), Some("unavailable"));
            assert_eq!(get("timeout").as_deref(), Some("0"));
            // A connection of its own, started anew: the room list's and the
            // encryption's positions are not touched.
            assert_eq!(get("pos"), None);
            assert_eq!(body["conn_id"], "chat.dirac.membership");
            assert_eq!(body.get("pos"), None);
            // No extension: nothing queued for the device is taken.
            assert!(
                body.get("extensions").is_none_or(|extensions| extensions.as_object().is_none_or(
                    |extensions| extensions
                        .values()
                        .all(|e| e.get("enabled") != Some(&json!(true)))
                )),
                "{body}"
            );
            assert!(body.get("lists").is_none_or(|lists| lists == &json!({})), "{body}");
            assert_eq!(body["room_subscriptions"].as_object().unwrap().len(), 1);
            // By user ID too: Continuwuity does not read `$ME`.
            assert_eq!(
                body["room_subscriptions"][hall.as_str()]["required_state"],
                json!([["m.room.member", "$ME"], ["m.room.member", ME]])
            );
        }
    }

    #[async_test]
    async fn test_one_sliding_sync_asks_at_a_time() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        Mock::given(method("GET"))
            .and(path_regex(STATE_PATH))
            .respond_with(ResponseTemplate::new(404).set_body_json(not_shown(404).1))
            .mount(server.server())
            .await;
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/joined_rooms"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "joined_rooms": [] })))
            .mount(server.server())
            .await;
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (counting, highest) = (now.clone(), most.clone());
        Mock::given(method("POST"))
            .and(path(SLIDING_SYNC_PATH))
            .respond_with(move |_: &Request| {
                let in_flight = counting.fetch_add(1, Ordering::SeqCst) + 1;
                highest.fetch_max(in_flight, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(100));
                counting.fetch_sub(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({ "pos": "0" }))
            })
            .mount(server.server())
            .await;

        let (first, second) = tokio::join!(
            client.ask_own_membership(room_id!("!hall:localhost")),
            client.ask_own_membership(room_id!("!yard:localhost")),
        );
        first.unwrap();
        second.unwrap();
        assert_eq!(most.load(Ordering::SeqCst), 1);
    }

    #[async_test]
    async fn test_a_former_members_history_gives_its_leave_where_it_may_read_it() {
        let hall = owned_room_id!("!hall:localhost");
        let history = |visibility: &str| {
            let mut response = own_member_response(&hall, "join");
            if visibility.is_empty() {
                return response;
            }
            let room = response.rooms.get_mut(&hall).unwrap();
            room.required_state.push(
                Raw::new(&json!({
                    "type": "m.room.history_visibility", "sender": "@frank:localhost",
                    "state_key": "", "event_id": "$visibility", "origin_server_ts": 1,
                    "content": { "history_visibility": visibility },
                }))
                .unwrap()
                .cast_unchecked(),
            );
            response
        };
        let chunk = json!({ "chunk": [
            dict_with_room(member_of("@grace:localhost", "$grace", "join")),
            dict_with_room(member("$ban", "ban", "@frank:localhost")),
        ], "start": "s9" });
        let cases = [
            ("joined", (200, chunk.clone()), "banned $ban", 1),
            ("invited", (200, chunk.clone()), "banned $ban", 1),
            // A room whose history is shared shows a former member nothing.
            ("shared", (200, chunk.clone()), "left ", 0),
            // One whose history visibility is not held here may show it.
            ("", (200, chunk), "banned $ban", 1),
            ("", (500, json!({ "errcode": "M_UNKNOWN", "error": "down" })), "left ", 1),
            ("joined", (200, json!({ "chunk": [], "start": "s9" })), "left ", 1),
            ("joined", (403, json!({ "errcode": "M_FORBIDDEN", "error": "no" })), "left ", 1),
            // A history that fails is no answer: the question fails.
            ("joined", (500, json!({ "errcode": "M_UNKNOWN", "error": "down" })), "error", 1),
            (
                "joined",
                (429, json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "slow down" })),
                "error",
                1,
            ),
        ];
        for (visibility, messages, expected, asked) in cases {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;
            process(&client, &history(visibility)).await;
            answer_questions(&server, not_shown(404), None).await;
            Mock::given(method("GET"))
                .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/messages$"))
                .and(query_param("dir", "b"))
                .respond_with(ResponseTemplate::new(messages.0).set_body_json(messages.1))
                .expect(asked)
                .mount(server.server())
                .await;
            let said = client.ask_own_membership(&hall).await.map_or("error".to_owned(), shown);
            assert_eq!(said, expected, "{visibility}");
        }
    }

    fn member_of(user: &str, event_id: &str, membership: &str) -> Value {
        json!({
            "type": "m.room.member", "sender": user, "state_key": user,
            "event_id": event_id, "origin_server_ts": 1,
            "content": { "membership": membership },
        })
    }

    fn dict_with_room(mut event: Value) -> Value {
        event["room_id"] = json!("!hall:localhost");
        event
    }

    fn invitation(hall: &ruma::RoomId, inviter: &str) -> http::Response {
        let mut room = http::response::Room::new();
        // The inviter's own member event too: it names who invited.
        room.invite_state = Some(vec![
            Raw::new(&json!({
                "type": "m.room.member", "sender": inviter, "state_key": inviter,
                "content": { "membership": "join" },
            }))
            .unwrap()
            .cast_unchecked(),
            Raw::new(&json!({
                "type": "m.room.member", "sender": inviter, "state_key": ME,
                "content": { "membership": "invite" },
            }))
            .unwrap()
            .cast_unchecked(),
        ]);
        let mut response = http::Response::new("1".to_owned());
        response.rooms.insert(hall.to_owned(), room);
        response
    }

    fn own_member_response(hall: &ruma::RoomId, membership: &str) -> http::Response {
        let mut room = http::response::Room::new();
        room.required_state = vec![
            Raw::new(&member(&format!("${membership}"), membership, ME)).unwrap().cast_unchecked(),
        ];
        let mut response = http::Response::new("1".to_owned());
        response.rooms.insert(hall.to_owned(), room);
        response
    }

    /// Applies a sliding sync response whose request was sent now.
    async fn process(client: &crate::Client, response: &http::Response) {
        let base = client.base_client();
        base.process_sliding_sync_sent_at(
            response,
            &RequestedRequiredStates::default(),
            &base.state_store_lock().lock().await,
            Some(client.own_membership_ticket()),
        )
        .await
        .unwrap();
    }

    /// Answers each `POST` to a room's `action` (`join`, `leave`, `forget`)
    /// after `delay`, and tells when one reached the homeserver.
    async fn answer_later(
        server: &MatrixMockServer,
        action: &str,
        body: Value,
        delay: Duration,
    ) -> Arc<Notify> {
        let reached = Arc::new(Notify::new());
        let tell = reached.clone();
        Mock::given(method("POST"))
            .and(path_regex(format!(r"^/_matrix/client/v3/rooms/[^/]+/{action}$")))
            .respond_with(move |_: &Request| {
                tell.notify_one();
                ResponseTemplate::new(200).set_body_json(body.clone()).set_delay(delay)
            })
            .mount(server.server())
            .await;
        reached
    }

    /// Changed for Dirac: the homeserver's answers after a join that
    /// accepted `inviter`'s invitation, where the inviter of a join comes
    /// from: the own join, naming the invite it replaced, and that invite.
    async fn join_replacing_invite(server: &MatrixMockServer, hall: &ruma::RoomId, inviter: &str) {
        let now: u64 = ruma::MilliSecondsSinceUnixEpoch::now().get().into();
        let mut join = member("$the-join", "join", ME);
        join["room_id"] = json!(hall);
        join["origin_server_ts"] = json!(now);
        join["unsigned"] = json!({ "replaces_state": "$the-invite" });
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/state/m\.room\.member/[^/]+$"))
            .and(query_param("format", "event"))
            .respond_with(ResponseTemplate::new(200).set_body_json(join))
            .mount(server.server())
            .await;
        let mut invite = member("$the-invite", "invite", inviter);
        invite["room_id"] = json!(hall);
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/event/[^/]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(invite))
            .mount(server.server())
            .await;
    }

    /// Long enough for the test to apply a sync response while a request
    /// that reached the homeserver waits for its answer.
    const HELD: Duration = Duration::from_millis(500);

    #[async_test]
    async fn test_a_join_answer_after_the_sync_brought_an_invitation_again_is_in_doubt() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let hall = owned_room_id!("!hall:localhost");
        process(&client, &invitation(&hall, "@frank:localhost")).await;
        assert_eq!(client.get_room(&hall).unwrap().state(), RoomState::Invited);

        // The homeserver takes the join; its answer is held while the
        // invitation comes through the sync again.
        let reached = answer_later(&server, "join", json!({ "room_id": hall }), HELD).await;
        let join = tokio::spawn({
            let client = client.clone();
            let hall = hall.clone();
            async move { client.join_room_by_id(&hall).await }
        });
        reached.notified().await;
        process(&client, &invitation(&hall, "@frank:localhost")).await;

        // Joined, as the homeserver took it, while it is asked whether the
        // invitation is newer.
        let room = join.await.unwrap().unwrap();
        assert_eq!(room.state(), RoomState::Joined);
        assert_eq!(room.membership_doubt(), Some(MembershipDoubt::default()));
    }

    #[async_test]
    async fn test_a_forget_overtaken_by_a_new_invitation_keeps_the_room() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let hall = owned_room_id!("!hall:localhost");
        process(&client, &own_member_response(&hall, "leave")).await;
        let room = client.get_room(&hall).unwrap();
        assert_eq!(room.state(), RoomState::Left);

        let reached = answer_later(&server, "forget", json!({}), HELD).await;
        let forget = tokio::spawn({
            let room = room.clone();
            async move { room.forget().await }
        });
        reached.notified().await;
        process(&client, &invitation(&hall, "@grace:localhost")).await;
        forget.await.unwrap().unwrap();

        let room = client.get_room(&hall).expect("the room is kept");
        assert_eq!(room.state(), RoomState::Invited);
        assert_eq!(room.membership_doubt(), Some(MembershipDoubt { forgotten: true }));
    }

    #[async_test]
    async fn test_a_declined_invitation_is_forgotten_unless_a_new_one_overtakes_it() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let hall = owned_room_id!("!hall:localhost");

        // The invitation comes again while the decline is on its way: the
        // room shows as left at once, and is forgotten as a decline asks.
        process(&client, &invitation(&hall, "@frank:localhost")).await;
        let left = answer_later(&server, "leave", json!({}), HELD).await;
        let forgot = answer_later(&server, "forget", json!({}), Duration::ZERO).await;
        let room = client.get_room(&hall).unwrap();
        let decline = tokio::spawn(async move { room.leave().await });
        left.notified().await;
        process(&client, &invitation(&hall, "@frank:localhost")).await;
        decline.await.unwrap().unwrap();
        forgot.notified().await;
        assert!(client.get_room(&hall).is_none(), "the declined invitation is forgotten");

        // A new invitation comes while the forget after a decline is on its
        // way: the room is kept, and asked about.
        server.server().reset().await;
        process(&client, &invitation(&hall, "@frank:localhost")).await;
        // Right after the decline, the invitation may be one the sync still
        // had: the homeserver is asked first.
        let room = client.get_room(&hall).unwrap();
        assert_eq!(room.state(), RoomState::Left);
        assert_eq!(room.membership_doubt(), Some(MembershipDoubt { forgotten: true }));
        let ticket = client.own_membership_ticket();
        let said = ServerMembership::Invited(Vec::new());
        assert!(room.settle_own_membership(ticket, said, || true).await.unwrap());
        assert_eq!(room.state(), RoomState::Invited);
        answer_later(&server, "leave", json!({}), Duration::ZERO).await;
        let forgetting = answer_later(&server, "forget", json!({}), HELD).await;
        let room = client.get_room(&hall).unwrap();
        let decline = tokio::spawn(async move { room.leave().await });
        forgetting.notified().await;
        process(&client, &invitation(&hall, "@grace:localhost")).await;
        decline.await.unwrap().unwrap();
        let room = client.get_room(&hall).expect("the room is kept");
        assert_eq!(room.membership_doubt(), Some(MembershipDoubt { forgotten: true }));
        let ticket = client.own_membership_ticket();
        let said = ServerMembership::Invited(Vec::new());
        assert!(room.settle_own_membership(ticket, said, || true).await.unwrap());
        assert_eq!(room.state(), RoomState::Invited);
        assert_eq!(room.membership_doubt(), None);
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_key_bundle_waits_while_the_join_is_asked_about() {
        use matrix_sdk_base::crypto::{
            store::types::RoomKeyBundleInfo, vodozemac::Curve25519PublicKey,
        };

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let hall = owned_room_id!("!hall:localhost");
        let frank = ruma::owned_user_id!("@frank:localhost");
        process(&client, &invitation(&hall, frank.as_str())).await;
        join_replacing_invite(&server, &hall, frank.as_str()).await;

        let reached = answer_later(&server, "join", json!({ "room_id": hall }), HELD).await;
        let join = tokio::spawn({
            let client = client.clone();
            let hall = hall.clone();
            async move { client.join_room_by_id(&hall).await }
        });
        reached.notified().await;
        process(&client, &invitation(&hall, frank.as_str())).await;
        let room = join.await.unwrap().unwrap();
        assert!(room.membership_doubt().is_some());

        // A bundle from the inviter that arrives while the homeserver is asked
        // waits, and is taken once it says joined.
        let bundle = RoomKeyBundleInfo {
            sender: frank.clone(),
            sender_key: Curve25519PublicKey::from_bytes([0u8; 32]),
            room_id: hall.clone(),
        };
        let accepts = || crate::room::shared_room_history::should_accept_key_bundle(&room, &bundle);
        assert!(!accepts().await, "not taken while asked");
        let ticket = client.own_membership_ticket();
        assert!(
            room.settle_own_membership(ticket, ServerMembership::Joined(None), || true)
                .await
                .unwrap()
        );
        assert!(accepts().await, "taken once the homeserver said joined");

        // Not once it says the account is not in the room.
        let ticket = client.own_membership_ticket();
        assert!(
            room.settle_own_membership(ticket, ServerMembership::Left(None), || true)
                .await
                .unwrap()
        );
        assert!(!accepts().await, "refused once the homeserver said left");
    }

    #[async_test]
    async fn test_a_refused_decline_keeps_the_invitation() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let hall = owned_room_id!("!hall:localhost");
        process(&client, &invitation(&hall, "@frank:localhost")).await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/leave$"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({ "errcode": "M_FORBIDDEN", "error": "no" })),
            )
            .mount(server.server())
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/forget$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(0)
            .mount(server.server())
            .await;

        // The homeserver refuses the decline: the invitation stays, and the
        // refusal is the answer.
        let room = client.get_room(&hall).unwrap();
        room.leave().await.unwrap_err();
        let room = client.get_room(&hall).expect("the invitation stays");
        assert_eq!(room.state(), RoomState::Invited);
        assert_eq!(room.membership_doubt(), None);
    }

    fn members_answer(event_id: &str) -> Value {
        let mut event = member(event_id, "join", ME);
        event["room_id"] = json!("!hall:localhost");
        json!({ "chunk": [event] })
    }

    #[async_test]
    async fn test_a_member_list_asked_before_a_membership_change_is_not_taken() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let hall = owned_room_id!("!hall:localhost");
        process(&client, &own_member_response(&hall, "join")).await;
        // What the homeserver answers when asked for the member list now.
        let answer = Arc::new(Mutex::new(members_answer("$join")));
        let reached = Arc::new(Notify::new());
        let (tell, now) = (reached.clone(), answer.clone());
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/members$"))
            .respond_with(move |_: &Request| {
                tell.notify_one();
                let body = now.lock().unwrap().clone();
                ResponseTemplate::new(200).set_body_json(body).set_delay(HELD)
            })
            .mount(server.server())
            .await;

        // Kicked, as the homeserver says, while the member list it put
        // together before is on its way: the list does not bring the join
        // back, and the one asked for again says what the homeserver says
        // now.
        let room = client.get_room(&hall).unwrap();
        let members = tokio::spawn({
            let room = room.clone();
            async move { room.request_members().await }
        });
        reached.notified().await;
        let mut kick = member("$kick", "leave", "@frank:localhost");
        kick["room_id"] = json!("!hall:localhost");
        *answer.lock().unwrap() = json!({ "chunk": [kick.clone()] });
        let kick: Raw<ruma::events::AnySyncStateEvent> = Raw::new(&kick).unwrap().cast_unchecked();
        let ticket = client.own_membership_ticket();
        assert!(
            room.settle_own_membership(ticket, ServerMembership::Left(Some(kick)), || true)
                .await
                .unwrap()
        );
        members.await.unwrap().unwrap();
        let own = room.get_member_no_sync(ruma::user_id!("@example:localhost")).await.unwrap();
        assert_eq!(own.unwrap().event().event_id().map(|id| id.as_str()), Some("$kick"));
        assert!(room.are_members_synced(), "the list asked for again is taken");
        // The second request reached the homeserver too.
        reached.notified().await;
        *answer.lock().unwrap() = members_answer("$join");

        // Forgotten and known again while the list is on its way: the list
        // is not taken for the new room.
        let members = tokio::spawn({
            let room = room.clone();
            async move { room.request_members().await }
        });
        reached.notified().await;
        client.base_client().forget_room(&hall).await.unwrap();
        process(&client, &own_member_response(&hall, "join")).await;
        members.await.unwrap().unwrap();
        let room = client.get_room(&hall).unwrap();
        assert!(!room.are_members_synced());

        // With nothing in between, the list is taken.
        room.request_members().await.unwrap();
        assert!(room.are_members_synced());
    }

    /// Serves the room's member list as `answer` holds it when a request
    /// comes, after `HELD`; `reached` is told of each request once its
    /// answer is taken, and `asked` counts them.
    async fn serve_members_held(
        server: &MatrixMockServer,
        answer: Arc<Mutex<Value>>,
    ) -> (Arc<Notify>, Arc<std::sync::atomic::AtomicUsize>) {
        let reached = Arc::new(Notify::new());
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (tell, count) = (reached.clone(), asked.clone());
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/members$"))
            .respond_with(move |_: &Request| {
                let body = answer.lock().unwrap().clone();
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tell.notify_one();
                ResponseTemplate::new(200).set_body_json(body).set_delay(HELD)
            })
            .mount(server.server())
            .await;
        (reached, asked)
    }

    /// Changed for Dirac: a member list can be overtaken by the account's
    /// own membership more than once around a join (the join, then the
    /// sync's news of it): it is asked for a third time, so that whoever
    /// asked gets the room's members.
    #[async_test]
    async fn test_a_member_list_overtaken_twice_by_own_changes_is_asked_a_third_time() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let hall = owned_room_id!("!hall:localhost");
        process(&client, &own_member_response(&hall, "join")).await;
        let answer = Arc::new(Mutex::new(members_answer("$join")));
        let (reached, asked) = serve_members_held(&server, answer.clone()).await;
        let room = client.get_room(&hall).unwrap();
        let members = tokio::spawn({
            let room = room.clone();
            async move { room.request_members().await }
        });
        let event = |id: &str, membership: &str| {
            let mut event = member(id, membership, ME);
            event["room_id"] = json!("!hall:localhost");
            event
        };
        let settled = [
            ServerMembership::Left(Some(raw_state(event("$kick", "leave")))),
            ServerMembership::Joined(Some(raw_state(event("$rejoin", "join")))),
        ];
        for membership in settled {
            reached.notified().await;
            let ticket = client.own_membership_ticket();
            assert!(room.settle_own_membership(ticket, membership, || true).await.unwrap());
        }
        *answer.lock().unwrap() = json!({ "chunk": [event("$rejoin", "join")] });
        members.await.unwrap().unwrap();
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert!(room.are_members_synced(), "the third list is taken");
        let own = room.get_member_no_sync(ruma::user_id!("@example:localhost")).await.unwrap();
        assert_eq!(own.unwrap().event().event_id().map(|id| id.as_str()), Some("$rejoin"));
    }

    /// Changed for Dirac: a preparation that waits because the room's last
    /// member lists came back behind does so before taking the room's lock,
    /// which a message needs.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_preparation_waits_for_member_lists_outside_the_rooms_lock() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let hall = owned_room_id!("!hall:localhost");
        let mut room = http::response::Room::new();
        room.required_state = vec![
            raw_state(member("$join", "join", ME)),
            raw_state(json!({
                "type": "m.room.encryption", "sender": ME, "state_key": "",
                "event_id": "$encryption", "origin_server_ts": 1,
                "content": { "algorithm": "m.megolm.v1.aes-sha2" },
            })),
        ];
        let mut response = http::Response::new("1".to_owned());
        response.rooms.insert(hall.clone(), room);
        process(&client, &response).await;
        let room = client.get_room(&hall).unwrap();
        assert!(room.encryption_state().is_encrypted());
        // Four lists in a row came back behind: the next waits two seconds.
        for _ in 0..4 {
            room.note_member_request(false);
        }

        let preparing = tokio::spawn({
            let room = room.clone();
            async move { room.prepare_to_encrypt().await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let lock = tokio::time::timeout(
            Duration::from_millis(500),
            client.room_encryption_ready_lock(room.room_id()),
        )
        .await;
        assert!(lock.is_ok(), "the preparation waits with the room's lock");
        drop(lock);
        preparing.abort();
    }

    const BOB: &str = "@bob:localhost";

    fn bobs(event_id: &str, membership: &str) -> Value {
        json!({
            "type": "m.room.member",
            "sender": BOB,
            "state_key": BOB,
            "event_id": event_id,
            "origin_server_ts": 2,
            "room_id": "!hall:localhost",
            "content": { "membership": membership },
        })
    }

    fn raw_state(event: Value) -> Raw<ruma::events::AnySyncStateEvent> {
        Raw::new(&event).unwrap().cast_unchecked()
    }

    /// The room as the sync gives it first: the account joined, Bob with
    /// `membership`, and the history visible to `visibility`.
    fn hall_with_bob(hall: &ruma::RoomId, membership: &str, visibility: &str) -> http::Response {
        let mut room = http::response::Room::new();
        room.required_state = vec![
            raw_state(member("$join", "join", ME)),
            raw_state(bobs("$bob-before", membership)),
            raw_state(json!({
                "type": "m.room.history_visibility", "sender": ME, "state_key": "",
                "event_id": "$visibility", "origin_server_ts": 1,
                "content": { "history_visibility": visibility },
            })),
        ];
        let joined = if membership == "join" { 2 } else { 1 };
        room.joined_count = Some(ruma::UInt::from(joined as u32));
        room.invited_count = Some(ruma::UInt::from(u32::from(membership == "invite")));
        let mut response = http::Response::new("1".to_owned());
        response.rooms.insert(hall.to_owned(), room);
        response
    }

    /// A sync that shows Bob's new membership only in its timeline, as some
    /// homeservers do, with the counts that follow from it if `counts`.
    fn bob_in_timeline_only(hall: &ruma::RoomId, membership: &str, counts: bool) -> http::Response {
        let mut room = http::response::Room::new();
        room.timeline = vec![Raw::new(&bobs("$bob-after", membership)).unwrap().cast_unchecked()];
        if counts {
            let joined = if membership == "join" { 2 } else { 1 };
            room.joined_count = Some(ruma::UInt::from(joined as u32));
            room.invited_count = Some(ruma::UInt::from(0u32));
        }
        let mut response = http::Response::new("2".to_owned());
        response.rooms.insert(hall.to_owned(), room);
        response
    }

    /// Changed for Dirac: a member list the homeserver put together before
    /// a membership change that a sync shows only in its timeline (whose
    /// event is not stored as state) does not make the member list
    /// complete: it is asked for again, and the room key goes by the list
    /// that has the change. Before, the old list was taken as complete and
    /// stayed so: a member who joined was left without the key of a room
    /// whose history only joined members see, and one who left kept getting
    /// the keys.
    #[async_test]
    async fn test_a_member_list_asked_before_a_membership_shown_only_in_the_timeline_is_asked_again()
     {
        // (Bob's membership before, after, the history visibility, whether
        // the sync has the counts that follow)
        for (before, after, visibility, counts) in [
            ("invite", "join", "joined", true),
            ("join", "leave", "shared", true),
            ("invite", "join", "joined", false),
            ("join", "leave", "shared", false),
        ] {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;
            let hall = owned_room_id!("!hall:localhost");
            process(&client, &hall_with_bob(&hall, before, visibility)).await;
            let own = member("$join", "join", ME);
            let own = dict_with_room(own);
            let answer = Arc::new(Mutex::new(
                json!({ "chunk": [own.clone(), bobs("$bob-before", before)] }),
            ));
            let (reached, asked) = serve_members_held(&server, answer.clone()).await;

            // Bob's membership changes while the list put together before
            // is on its way, and the sync shows it only in the timeline.
            let room = client.get_room(&hall).unwrap();
            let members = tokio::spawn({
                let room = room.clone();
                async move { room.request_members().await }
            });
            reached.notified().await;
            *answer.lock().unwrap() = json!({ "chunk": [own, bobs("$bob-after", after)] });
            process(&client, &bob_in_timeline_only(&hall, after, counts)).await;
            members.await.unwrap().unwrap();
            assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2, "asked for again once");

            let base_room = client.base_client().get_room(&hall).unwrap();
            let recipients = client.base_client().room_key_recipients(&base_room).await.unwrap();
            let bob = ruma::user_id!("@bob:localhost");
            assert_eq!(
                recipients.iter().any(|user| user == bob),
                after == "join",
                "{before} then {after}: the room key goes to {recipients:?}"
            );
            let stored = room.get_member_no_sync(bob).await.unwrap().unwrap();
            assert_eq!(stored.membership().as_str(), after, "{before} then {after}");
            assert!(room.are_members_synced(), "the list asked for again is complete");
        }
    }

    #[async_test]
    async fn test_a_disputed_timeline_reaches_the_event_cache_of_a_room_held_as_invited() {
        for expected in [RoomState::Invited, RoomState::Knocked] {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;
            let event_cache = client.event_cache().unwrap();
            let hall = owned_room_id!("!hall:localhost");
            process(&client, &own_member_response(&hall, "join")).await;
            let sent = client.own_membership_ticket();
            let room = client.get_room(&hall).unwrap();
            let ticket = client.own_membership_ticket();
            if expected == RoomState::Invited {
                let said = ServerMembership::Invited(
                    invitation(&hall, "@frank:localhost").rooms[&hall]
                        .invite_state
                        .clone()
                        .unwrap(),
                );
                assert!(room.settle_own_membership(ticket, said, || true).await.unwrap());
            } else {
                client.base_client().room_knocked_since(&hall, Some(ticket)).await.unwrap();
            }
            assert_eq!(room.state(), expected);

            // A response put together before, with a message: the room stays
            // as it is while asked, and the message is kept, with nothing
            // fetched from the homeserver.
            let mut response = own_member_response(&hall, "join");
            response.rooms.get_mut(&hall).unwrap().timeline = vec![
                Raw::new(&json!({
                    "type": "m.room.message", "sender": "@frank:localhost",
                    "event_id": "$held", "origin_server_ts": 2,
                    "content": { "msgtype": "m.text", "body": "hi" },
                }))
                .unwrap()
                .cast_unchecked(),
            ];
            let base = client.base_client();
            let sync = base
                .process_sliding_sync_sent_at(
                    &response,
                    &RequestedRequiredStates::default(),
                    &base.state_store_lock().lock().await,
                    Some(sent),
                )
                .await
                .unwrap();
            assert_eq!(room.state(), expected);
            assert!(room.membership_doubt().is_some());
            event_cache.handle_room_updates(sync.rooms).await.unwrap();
            let (cache, _drop) = event_cache.room(&hall).await.unwrap();
            assert!(
                cache.find_event(ruma::event_id!("$held")).await.unwrap().is_some(),
                "{expected:?}"
            );
        }
    }

    #[cfg(feature = "sqlite")]
    #[async_test]
    async fn test_a_kick_answered_without_the_member_event_stays_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let hall = owned_room_id!("!hall:localhost");
        {
            let server = MatrixMockServer::new().await;
            let client = server
                .client_builder()
                .on_builder(|builder| builder.sqlite_store(dir.path(), None))
                .build()
                .await;
            process(&client, &own_member_response(&hall, "join")).await;
            let room = client.get_room(&hall).unwrap();
            assert!(room.joined_user_ids().await.unwrap().iter().any(|user| user.as_str() == ME));

            // Kicked on Continuwuity: its member event is not shown, and the
            // room is no longer served.
            answer_questions(&server, not_shown(404), None).await;
            let ticket = client.own_membership_ticket();
            let said = client.ask_own_membership(&hall).await.unwrap();
            assert!(matches!(said, ServerMembership::Left(None)));
            assert!(room.settle_own_membership(ticket, said, || true).await.unwrap());
        }

        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| builder.sqlite_store(dir.path(), None))
            .build()
            .await;
        let room = client.get_room(&hall).expect("the room is stored");
        assert_eq!(room.state(), RoomState::Left);
        assert!(!room.joined_user_ids().await.unwrap().iter().any(|user| user.as_str() == ME));
        assert!(
            room.get_member_no_sync(ruma::user_id!("@example:localhost")).await.unwrap().is_none()
        );
    }
}
