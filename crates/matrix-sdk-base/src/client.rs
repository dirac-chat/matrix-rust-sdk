// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2020 Damir Jelić
// Copyright 2020 The Matrix.org Foundation C.I.C.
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

#[cfg(all(feature = "e2e-encryption", feature = "unstable-msc4354"))]
use std::sync::Mutex as StdMutex;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    ops::Deref,
};
#[cfg(feature = "e2e-encryption")]
use std::{sync::Arc, time::Duration};

use eyeball::{SharedObservable, Subscriber};
use eyeball_im::{Vector, VectorDiff};
use futures_util::Stream;
#[cfg(all(feature = "e2e-encryption", feature = "unstable-msc4354"))]
use matrix_sdk_common::executor::AbortOnDrop;
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_common::sleep::sleep;
use matrix_sdk_common::{cross_process_lock::CrossProcessLockConfig, timer};
#[cfg(feature = "experimental-x509-identity-verification")]
use matrix_sdk_crypto::x509::{RawX509Signer, RawX509Verifier};
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_crypto::{
    CollectStrategy, DecryptionSettings, EncryptionSettings, OlmError, OlmMachine,
    OlmMachineBuilder, TrustRequirement, store::DynCryptoStore,
    store::types::RoomPendingKeyBundleDetails, types::requests::ToDeviceRequest,
};
#[cfg(doc)]
use ruma::DeviceId;
#[cfg(any(feature = "unstable-msc4536", feature = "e2e-encryption"))]
use ruma::MilliSecondsSinceUnixEpoch;
#[cfg(feature = "e2e-encryption")]
use ruma::events::room::{history_visibility::HistoryVisibility, member::MembershipState};
use ruma::{
    OwnedRoomId, OwnedUserId, RoomId, UserId,
    api::client::{self as api, sync::sync_events::msc4186},
    events::{
        StateEvent, StateEventType,
        ignored_user_list::IgnoredUserListEventContent,
        push_rules::{PushRulesEvent, PushRulesEventContent},
        room::member::{RoomMemberEvent, SyncRoomMemberEvent},
    },
    profile::UserProfileUpdate,
    push::Ruleset,
    serde::Raw,
};
use tokio::sync::{Mutex, MutexGuard, broadcast};
#[cfg(feature = "e2e-encryption")]
use tokio::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use tracing::{Level, debug, info, instrument, warn};

#[cfg(feature = "e2e-encryption")]
use crate::RoomMemberships;
use crate::{
    MembershipAction, MembershipDoubt, MembershipTicket, RawStateEventWithKeys, RoomStateFilter,
    ServerMembership, SessionMeta, StateStore,
    deserialized_responses::DisplayName,
    error::{Error, Result},
    event_cache::store::EventCacheStoreLock,
    media::store::MediaStoreLock,
    response_processors::{self as processors, Context},
    room::{
        Room, RoomInfoNotableUpdate, RoomInfoNotableUpdateReasons, RoomMembersUpdate, RoomState,
    },
    store::{
        AvatarCache, BaseStateStore, DynStateStore, MemoryStore, Result as StoreResult,
        RoomLoadSettings, StateChanges, StateStoreDataKey, StateStoreDataValue, StateStoreExt,
        StoreConfig,
        ambiguity_map::{AmbiguityCache, is_member_active},
    },
    sync::{RoomUpdates, SyncResponse},
};

/// A no (network) IO client implementation.
///
/// This client is a state machine that receives responses and events and
/// accordingly updates its state. It is not designed to be used directly, but
/// rather through `matrix_sdk::Client`.
///
/// ```rust
/// use matrix_sdk_base::{
///     BaseClient, DmRoomDefinition, ThreadingSupport, store::StoreConfig,
/// };
/// use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
///
/// let client = BaseClient::new(
///     StoreConfig::new(CrossProcessLockConfig::multi_process(
///         "cross-process-holder-name".to_owned(),
///     )),
///     ThreadingSupport::Disabled,
///     DmRoomDefinition::default(),
/// );
/// ```
#[derive(Clone)]
pub struct BaseClient {
    /// The state store.
    pub(crate) state_store: BaseStateStore,

    /// The store used by the event cache.
    event_cache_store: EventCacheStoreLock,

    /// The store used by the media cache.
    media_store: MediaStoreLock,

    /// The store used for encryption.
    ///
    /// This field is only meant to be used for `OlmMachine` initialization. All
    /// operations on it happen inside the `OlmMachine`.
    #[cfg(feature = "e2e-encryption")]
    crypto_store: Arc<DynCryptoStore>,

    /// The olm-machine that is created once the
    /// [`SessionMeta`][crate::session::SessionMeta] is set via
    /// [`BaseClient::activate`]
    #[cfg(feature = "e2e-encryption")]
    olm_machine: Arc<RwLock<Option<OlmMachine>>>,

    /// Observable of when a user is ignored/unignored.
    pub(crate) ignore_user_list_changes: SharedObservable<Vec<OwnedUserId>>,

    /// Broadcasts the user IDs whose global profile changed during a sync.
    /// Requires the Profiles sliding sync extension to be enabled.
    pub(crate) global_profile_updates_sender: broadcast::Sender<BTreeSet<OwnedUserId>>,

    /// The strategy to use for picking recipient devices, when sending an
    /// encrypted message.
    #[cfg(feature = "e2e-encryption")]
    pub room_key_recipient_strategy: CollectStrategy,

    /// The settings to use for decrypting events.
    #[cfg(feature = "e2e-encryption")]
    pub decryption_settings: DecryptionSettings,

    /// If the client should handle verification events received when syncing.
    #[cfg(feature = "e2e-encryption")]
    pub handle_verification_events: bool,

    /// The task retrying to decrypt encrypted sticky events (MSC4354) as room
    /// keys arrive. Bound to the room keys stream of the current `OlmMachine`,
    /// so it is replaced whenever the machine is.
    #[cfg(all(feature = "e2e-encryption", feature = "unstable-msc4354"))]
    sticky_redecryptor: Arc<StdMutex<Option<AbortOnDrop<()>>>>,

    /// Whether the client supports threads or not.
    pub threading_support: ThreadingSupport,

    /// If supported, the signer that allows us to sign our cross-signing key
    /// with an X.509 certificate.
    #[cfg(feature = "experimental-x509-identity-verification")]
    x509_signer: Option<Arc<dyn RawX509Signer>>,

    /// If supported, the verifier that allows us to verify that items have been
    /// signed by a valid X.509 certificate.
    #[cfg(feature = "experimental-x509-identity-verification")]
    x509_verifier: Option<Arc<dyn RawX509Verifier>>,

    /// The definition of what is considered a DM room.
    pub dm_room_definition: DmRoomDefinition,
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for BaseClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BaseClient")
            .field("session_meta", &self.state_store.session_meta())
            .field("sync_token", &self.state_store.sync_token)
            .finish_non_exhaustive()
    }
}

/// Whether this client instance supports threading or not. Currently used to
/// determine how the client handles read receipts and unread count computations
/// on the base SDK level.
///
/// Timelines on the other hand have a separate `TimelineFocus`
/// `hide_threaded_events` associated value that can be used to hide threaded
/// events but also to enable threaded read receipt sending. This is because
/// certain timeline instances should ignore threading no matter what's defined
/// at the client level. One such example are media filtered timelines which
/// should contain all the room's media no matter what thread its in (unless
/// explicitly opted into).
#[derive(Clone, Copy, Debug)]
pub enum ThreadingSupport {
    /// Threading enabled.
    Enabled {
        /// Enable client-wide thread subscriptions support (MSC4306 / MSC4308).
        ///
        /// This may cause filtering out of thread subscriptions, and loading
        /// the thread subscriptions via the sliding sync extension, when the
        /// room list service is being used.
        with_subscriptions: bool,
    },
    /// Threading disabled.
    Disabled,
}

impl BaseClient {
    /// Create a new client.
    ///
    /// # Arguments
    ///
    /// - `config` - the configuration for the stores (state store, event cache
    ///   store and crypto store).
    pub fn new(
        config: StoreConfig,
        threading_support: ThreadingSupport,
        dm_room_definition: DmRoomDefinition,
    ) -> Self {
        let store = BaseStateStore::new(config.state_store)
            .with_exclusive_access(config.exclusive_store_access);

        BaseClient {
            state_store: store,
            event_cache_store: config.event_cache_store,
            media_store: config.media_store,
            #[cfg(feature = "e2e-encryption")]
            crypto_store: config.crypto_store,
            #[cfg(feature = "e2e-encryption")]
            olm_machine: Default::default(),
            ignore_user_list_changes: Default::default(),
            global_profile_updates_sender: broadcast::Sender::new(16),
            #[cfg(feature = "e2e-encryption")]
            room_key_recipient_strategy: Default::default(),
            #[cfg(feature = "e2e-encryption")]
            decryption_settings: DecryptionSettings {
                sender_device_trust_requirement: TrustRequirement::Untrusted,
            },
            #[cfg(feature = "e2e-encryption")]
            handle_verification_events: true,
            #[cfg(all(feature = "e2e-encryption", feature = "unstable-msc4354"))]
            sticky_redecryptor: Default::default(),
            threading_support,
            #[cfg(feature = "experimental-x509-identity-verification")]
            x509_signer: None,
            #[cfg(feature = "experimental-x509-identity-verification")]
            x509_verifier: None,
            dm_room_definition,
        }
    }

    /// Clones the current base client to use the same crypto store but a
    /// different, in-memory store config, and resets transient state.
    #[cfg(feature = "e2e-encryption")]
    pub async fn clone_with_in_memory_state_store(
        &self,
        cross_process_mode: CrossProcessLockConfig,
        handle_verification_events: bool,
    ) -> Result<Self> {
        let config = StoreConfig::new(cross_process_mode).state_store(MemoryStore::new());
        let config = config.crypto_store(self.crypto_store.clone());

        let copy = Self {
            state_store: BaseStateStore::new(config.state_store),
            event_cache_store: config.event_cache_store,
            media_store: config.media_store,
            // We copy the crypto store as well as the `OlmMachine` for two
            // reasons:
            //
            // 1. The `self.crypto_store` is the same as the one used inside the `OlmMachine`.
            // 2. We need to ensure that the parent and child use the same data and caches inside
            //    the `OlmMachine` so the various ratchets and places where new randomness gets
            //    introduced don't diverge, i.e. one-time keys that get generated by the Olm Account
            //    or Olm sessions when they encrypt or decrypt messages.
            crypto_store: self.crypto_store.clone(),
            olm_machine: self.olm_machine.clone(),
            ignore_user_list_changes: Default::default(),
            global_profile_updates_sender: broadcast::Sender::new(16),
            room_key_recipient_strategy: self.room_key_recipient_strategy.clone(),
            decryption_settings: self.decryption_settings.clone(),
            handle_verification_events,
            #[cfg(feature = "unstable-msc4354")]
            sticky_redecryptor: Default::default(),
            threading_support: self.threading_support,
            #[cfg(feature = "experimental-x509-identity-verification")]
            x509_signer: self.x509_signer.clone(),
            #[cfg(feature = "experimental-x509-identity-verification")]
            x509_verifier: self.x509_verifier.clone(),
            dm_room_definition: self.dm_room_definition.clone(),
        };

        copy.state_store.derive_from_other(&self.state_store).await?;

        Ok(copy)
    }

    /// Provide the signer we will use to sign master signing keys and outgoing
    /// secret requests.
    #[cfg(feature = "experimental-x509-identity-verification")]
    pub fn set_x509_signer(&mut self, x509_signer: Option<Arc<dyn RawX509Signer>>) {
        self.x509_signer = x509_signer;
    }

    /// Provide the verifier we will use to verify master signing keys and
    /// incoming secret requests.
    #[cfg(feature = "experimental-x509-identity-verification")]
    pub fn set_x509_verifier(&mut self, x509_verifier: Option<Arc<dyn RawX509Verifier>>) {
        self.x509_verifier = x509_verifier
    }

    /// Clones the current base client to use the same crypto store but a
    /// different, in-memory store config, and resets transient state.
    #[cfg(not(feature = "e2e-encryption"))]
    #[allow(clippy::unused_async)]
    pub async fn clone_with_in_memory_state_store(
        &self,
        cross_process_store_config: CrossProcessLockConfig,
        _handle_verification_events: bool,
    ) -> Result<Self> {
        let config = StoreConfig::new(cross_process_store_config).state_store(MemoryStore::new());
        Ok(Self::new(config, ThreadingSupport::Disabled, DmRoomDefinition::default()))
    }

    /// Get the session meta information.
    ///
    /// If the client is currently logged in, this will return a [`SessionMeta`]
    /// object which contains the user ID and device ID. Otherwise it returns
    /// `None`.
    pub fn session_meta(&self) -> Option<&SessionMeta> {
        self.state_store.session_meta()
    }

    /// Get all the rooms this client knows about.
    pub fn rooms(&self) -> Vec<Room> {
        self.state_store.rooms()
    }

    /// Get all the rooms this client knows about, filtered by room state.
    pub fn rooms_filtered(&self, filter: RoomStateFilter) -> Vec<Room> {
        self.state_store.rooms_filtered(filter)
    }

    /// Get a stream of all the rooms changes, in addition to the existing
    /// rooms.
    pub fn rooms_stream(
        &self,
    ) -> (Vector<Room>, impl Stream<Item = Vec<VectorDiff<Room>>> + use<>) {
        self.state_store.rooms_stream()
    }

    /// Lookup the Room for the given RoomId, or create one, if it didn't exist
    /// yet in the store
    pub fn get_or_create_room(&self, room_id: &RoomId, room_state: RoomState) -> Room {
        self.state_store.get_or_create_room(room_id, room_state)
    }

    /// Get a reference to the state store.
    pub fn state_store(&self) -> &DynStateStore {
        self.state_store.deref()
    }

    /// Dirac: the pending redaction targets of the state store, and the
    /// rooms they withhold.
    pub fn redaction_targets(&self) -> &crate::store::redaction_targets::RedactionTargets {
        &self.state_store.redaction_targets
    }

    /// Get a reference to the event cache store.
    pub fn event_cache_store(&self) -> &EventCacheStoreLock {
        &self.event_cache_store
    }

    /// Get a reference to the media store.
    pub fn media_store(&self) -> &MediaStoreLock {
        &self.media_store
    }

    /// Check whether the client has been activated.
    ///
    /// See [`BaseClient::activate`] to know what it means.
    pub fn is_active(&self) -> bool {
        self.state_store.session_meta().is_some()
    }

    /// Activate the client.
    ///
    /// A client is considered active when:
    ///
    /// 1. It has a `SessionMeta` (user ID, device ID and access token),
    /// 2. Has loaded cached data from storage,
    /// 3. If encryption is enabled, it also initialized or restored its
    ///    `OlmMachine`.
    ///
    /// # Arguments
    ///
    /// - `session_meta` - The meta of a session that the user already has from
    ///   a previous login call.
    /// - `room_load_settings` — Specify how many rooms must be restored; use
    ///   `::default()` if you don't know which value to pick.
    /// - `custom_account` - A custom
    ///   [`matrix_sdk_crypto::vodozemac::olm::Account`] to be used for the
    ///   identity and one-time keys of this [`BaseClient`]. If no account is
    ///   provided, a new default one or one from the store will be used. If an
    ///   account is provided and one already exists in the store for this
    ///   [`UserId`]/[`DeviceId`] combination, an error will be raised. This is
    ///   useful if one wishes to create identity keys before knowing the
    ///   user/device IDs, e.g., to use the identity key as the device ID.
    ///
    /// # Panics
    ///
    /// This method panics if it is called twice.
    ///
    /// [`UserId`]: ruma::UserId
    pub async fn activate(
        &self,
        session_meta: SessionMeta,
        room_load_settings: RoomLoadSettings,
        #[cfg(feature = "e2e-encryption")] custom_account: Option<
            crate::crypto::vodozemac::olm::Account,
        >,
    ) -> Result<()> {
        debug!(user_id = ?session_meta.user_id, device_id = ?session_meta.device_id, "Activating the client");

        self.state_store.load_rooms(&session_meta.user_id, room_load_settings).await?;
        self.state_store.load_sync_token().await?;
        self.state_store.set_session_meta(session_meta);

        // Always notify subscribers, even if the stored value is the same as
        // the default one, so subscribers created before the activation
        // always receive exactly one update for the initial load.
        let ignore_user_list = self.get_ignore_user_list().await?;
        self.ignore_user_list_changes.set(ignore_user_list);

        #[cfg(feature = "e2e-encryption")]
        self.regenerate_olm(custom_account).await?;

        Ok(())
    }

    /// Recreate an `OlmMachine` from scratch.
    ///
    /// In particular, this will clear all its caches.
    ///
    /// Changed for Dirac: the old machine is waited for before the new one is
    /// made, so that the new one knows all the old one wrote, and waiting for
    /// it holds up nobody, see [`Self::olm_machine_unused()`].
    #[cfg(feature = "e2e-encryption")]
    pub async fn regenerate_olm(
        &self,
        custom_account: Option<crate::crypto::vodozemac::olm::Account>,
    ) -> Result<()> {
        tracing::debug!("regenerating OlmMachine");
        let session_meta = self.session_meta().ok_or(Error::OlmError(OlmError::MissingSession))?;

        let mut current = self.olm_machine_unused().await;

        // Recreate the `OlmMachine` and wipe the in-memory cache in the store
        // because we suspect it has stale data.
        let builder = OlmMachineBuilder::new(&session_meta.user_id, &session_meta.device_id)
            .with_crypto_store(self.crypto_store.clone())
            .with_custom_account(custom_account);

        #[cfg(feature = "experimental-x509-identity-verification")]
        let builder = builder
            .with_x509_verifier(self.x509_verifier.clone())
            .with_x509_signer(self.x509_signer.clone());

        let olm_machine = builder.build().await.map_err(OlmError::from)?;

        // Subscribe before the machine is shared, so that no room key is
        // missed.
        #[cfg(feature = "unstable-msc4354")]
        let room_keys_stream = olm_machine.store().room_keys_received_stream();

        *current = Some(olm_machine);
        drop(current);

        // Retry pending encrypted sticky events as this machine receives room
        // keys; the task bound to the previous machine, if any, is dropped.
        #[cfg(feature = "unstable-msc4354")]
        {
            let redecryptor = crate::sticky::spawn_redecryptor(
                room_keys_stream,
                self.olm_machine.clone(),
                self.decryption_settings.clone(),
                self.state_store.clone(),
            );
            *self.sticky_redecryptor.lock().unwrap() = Some(redecryptor);
        }

        Ok(())
    }

    /// Changed for Dirac: the `OlmMachine` to replace, once nobody uses it.
    ///
    /// It is asked for again and again instead of queued for. Work with the
    /// machine reads it again while it holds it, as a key query does whose
    /// answer the machine takes, and the lock lets no reader pass a waiting
    /// writer: the two would wait for each other for good, and everything
    /// that encrypts or decrypts behind them.
    #[cfg(feature = "e2e-encryption")]
    async fn olm_machine_unused(&self) -> RwLockWriteGuard<'_, Option<OlmMachine>> {
        loop {
            if let Ok(machine) = self.olm_machine.try_write() {
                return machine;
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Get the current, if any, sync token of the client. This will be None if
    /// the client didn't sync at least once.
    pub async fn sync_token(&self) -> Option<String> {
        self.state_store.sync_token.read().await.clone()
    }

    /// User has knocked on a room.
    ///
    /// Update the internal and cached state accordingly. Return the final Room.
    pub async fn room_knocked(&self, room_id: &RoomId) -> Result<Room> {
        self.room_knocked_since(room_id, None).await
    }

    /// [`Self::room_knocked`], for the answer to a knock sent after `ticket`
    /// was taken. See [`Self::room_joined_since`].
    pub async fn room_knocked_since(
        &self,
        room_id: &RoomId,
        ticket: Option<MembershipTicket>,
    ) -> Result<Room> {
        self.own_membership_answered(room_id, RoomState::Knocked, None, ticket).await
    }

    /// The user has joined a room using this specific client.
    ///
    /// This method should be called if the user accepts an invite or if they
    /// join a public room.
    ///
    /// The method will create a [`Room`] object if one does not exist yet and
    /// set the state of the [`Room`] to [`RoomState::Joined`]. The [`Room`]
    /// object will be persisted in the cache. Please note that the [`Room`]
    /// will be a stub until a sync has been received with the full room state
    /// using [`BaseClient::receive_sync_response`].
    ///
    /// Update the internal and cached state accordingly. Return the final Room.
    ///
    /// # Arguments
    ///
    /// - `room_id` - The unique ID identifying the joined room.
    /// - `inviter` - When joining this room in response to an invitation, the
    ///   inviter should be recorded before sending the join request to the
    ///   server. Providing the inviter here ensures that the
    ///   [`RoomPendingKeyBundleDetails`] are stored for this room.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use matrix_sdk_base::{BaseClient, store::StoreConfig, RoomState, ThreadingSupport, DmRoomDefinition};
    /// # use ruma::{OwnedRoomId, OwnedUserId, RoomId};
    /// use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
    /// # async {
    /// # let client = BaseClient::new(
    ///     StoreConfig::new(CrossProcessLockConfig::multi_process("example")),
    ///     ThreadingSupport::Disabled,
    ///     DmRoomDefinition::default()
    /// );
    /// # async fn send_join_request() -> anyhow::Result<OwnedRoomId> { todo!() }
    /// # async fn maybe_get_inviter(room_id: &RoomId) -> anyhow::Result<Option<OwnedUserId>> { todo!() }
    /// # let room_id: &RoomId = todo!();
    /// let maybe_inviter = maybe_get_inviter(room_id).await?;
    /// let room_id = send_join_request().await?;
    /// let room = client.room_joined(&room_id, maybe_inviter).await?;
    ///
    /// assert_eq!(room.state(), RoomState::Joined);
    /// # matrix_sdk_test::TestResult::Ok(()) };
    /// ```
    pub async fn room_joined(
        &self,
        room_id: &RoomId,
        inviter: Option<OwnedUserId>,
    ) -> Result<Room> {
        self.room_joined_since(room_id, inviter, None).await
    }

    /// A ticket to take before a request that changes or asks about the
    /// account's own membership of a room: an answer is out of date if the
    /// membership changed after it. See [`Self::room_joined_since`],
    /// [`Self::room_left_since`] and [`Self::settle_own_membership`].
    ///
    /// It is also the time a sliding sync request position is sent at: see
    /// [`Self::process_sliding_sync_sent_at`].
    pub fn own_membership_ticket(&self) -> MembershipTicket {
        self.state_store.own_memberships.lock().ticket()
    }

    /// Changed for Dirac: whether the account's own membership of the room
    /// changed after `ticket` was taken.
    pub fn own_membership_changed_since(&self, room_id: &RoomId, ticket: MembershipTicket) -> bool {
        self.state_store.own_memberships.lock().changed_since(room_id, ticket)
    }

    /// Makes sure tickets taken from now on come after `ticket`, one saved
    /// before a restart.
    pub fn observe_own_membership_ticket(&self, ticket: MembershipTicket) {
        self.state_store.own_memberships.lock().observe(ticket);
    }

    /// [`Self::room_joined`], for the answer to a join sent after `ticket`
    /// was taken.
    ///
    /// The join is recorded with the room ([`RoomInfo::membership_action`]):
    /// a sync response whose request position was sent before this answer
    /// and that says otherwise may be older than the join, and is not taken
    /// in (see [`Self::process_sliding_sync_sent_at`]).
    ///
    /// If the sync brought the join itself before its answer, the stream it
    /// came on is past the join: a later request on that stream is news
    /// ([`MembershipAction::crossed_by`]). If the sync changed the account's
    /// membership of the room otherwise while the join was on its way (a
    /// kick, a ban, an invitation), that change may be newer than the join:
    /// the room shows the join, which the homeserver took, and is marked as
    /// in doubt ([`RoomInfo::membership_doubt`]), for the homeserver to be
    /// asked.
    ///
    /// [`RoomInfo::membership_action`]: crate::RoomInfo::membership_action
    /// [`RoomInfo::membership_doubt`]: crate::RoomInfo::membership_doubt
    pub async fn room_joined_since(
        &self,
        room_id: &RoomId,
        inviter: Option<OwnedUserId>,
        ticket: Option<MembershipTicket>,
    ) -> Result<Room> {
        self.own_membership_answered(room_id, RoomState::Joined, inviter, ticket).await
    }

    /// Changed for Dirac: the user joined a room accepting an invite from
    /// `inviter`, as the homeserver said after the join, at `accepted_at`, the
    /// time of the own join event.
    ///
    /// Like [`BaseClient::room_joined`], but the accepted invite is remembered
    /// whatever state the room is in here, for a sync can mark it joined at
    /// any point of the join, and also for a room this client has not seen
    /// the invite of yet. A key bundle from `inviter` is accepted until a day
    /// after `accepted_at`, so a join repeated later finds the same join event
    /// and opens no new window.
    ///
    /// The record and the room's joined state are written under one hold of
    /// the state store's lock: a sync handled between the two would find the
    /// room still invited, and a room not joined clears its record.
    #[cfg(feature = "e2e-encryption")]
    pub async fn room_joined_accepting_invite(
        &self,
        room_id: &RoomId,
        inviter: &UserId,
        accepted_at: MilliSecondsSinceUnixEpoch,
    ) -> Result<Room> {
        self.room_joined_accepting_invite_since(room_id, inviter, accepted_at, None).await
    }

    /// Changed for Dirac: [`Self::room_joined_accepting_invite`], for the
    /// answer to a join sent after `ticket` was taken, recorded as
    /// [`Self::room_joined_since`] records it. The accepted invite is
    /// remembered also when the sync brought the join first, or holds the
    /// room's membership in doubt: a doubt that ends in anything but joined
    /// clears it again ([`Self::settle_own_membership`]).
    #[cfg(feature = "e2e-encryption")]
    pub async fn room_joined_accepting_invite_since(
        &self,
        room_id: &RoomId,
        inviter: &UserId,
        accepted_at: MilliSecondsSinceUnixEpoch,
        ticket: Option<MembershipTicket>,
    ) -> Result<Room> {
        let store_guard = self.state_store_lock().lock().await;
        if let Some(olm_machine) = self.olm_machine().await.as_ref() {
            olm_machine
                .store()
                .store_room_pending_key_bundle_accepted_at(room_id, inviter, accepted_at)
                .await?
        }
        self.own_membership_answered_with_guard(
            &store_guard,
            room_id,
            RoomState::Joined,
            None,
            ticket,
        )
        .await
    }

    /// User has left a room.
    ///
    /// Update the internal and cached state accordingly.
    pub async fn room_left(&self, room_id: &RoomId) -> Result<()> {
        self.room_left_since(room_id, None).await
    }

    /// [`Self::room_left`], for the answer to a leave sent after `ticket` was
    /// taken. See [`Self::room_joined_since`].
    pub async fn room_left_since(
        &self,
        room_id: &RoomId,
        ticket: Option<MembershipTicket>,
    ) -> Result<()> {
        self.own_membership_answered(room_id, RoomState::Left, None, ticket).await?;
        Ok(())
    }

    /// The answer to this client's own join, leave or knock, which set the
    /// account's membership of the room to `expected`.
    async fn own_membership_answered(
        &self,
        room_id: &RoomId,
        expected: RoomState,
        inviter: Option<OwnedUserId>,
        ticket: Option<MembershipTicket>,
    ) -> Result<Room> {
        // The room is read and written under the lock the sync writes under,
        // so that no sync result comes between.
        let store_guard = self.state_store_lock().lock().await;
        self.own_membership_answered_with_guard(&store_guard, room_id, expected, inviter, ticket)
            .await
    }

    /// [`Self::own_membership_answered`], under `store_guard`, the lock the
    /// sync writes under, held by the caller.
    async fn own_membership_answered_with_guard(
        &self,
        store_guard: &MutexGuard<'_, ()>,
        room_id: &RoomId,
        expected: RoomState,
        inviter: Option<OwnedUserId>,
        ticket: Option<MembershipTicket>,
    ) -> Result<Room> {
        #[cfg(feature = "e2e-encryption")]
        let known = self.state_store.room_exists(room_id);
        let room = self.state_store.get_or_create_room(room_id, expected);
        let previous = room.state();
        let (changed, echo, stamp) = {
            let mut own = self.state_store.own_memberships.lock();
            let changed = ticket.is_some_and(|ticket| own.changed_since(room_id, ticket));
            let echo = ticket.and_then(|ticket| own.echo_since(room_id, ticket, expected));
            (changed, echo, own.note_change(room_id))
        };

        // The sync changed the membership to something else while the request
        // was on its way: that change may be newer than this one. The room
        // shows what the request set meanwhile, since the homeserver took it,
        // and the homeserver is asked. A sync that brought the same
        // membership, or the change itself, leaves nothing in doubt; the
        // change is recorded either way, so that a response sent before it
        // cannot undo it.
        let in_doubt = changed && previous != expected;

        #[cfg(feature = "e2e-encryption")]
        if let Some(olm_machine) = self.olm_machine().await.as_ref() {
            if expected == RoomState::Joined {
                // An inviter is given only when the user explicitly accepted
                // an invite: remember who invited them, whatever the sync
                // brought while the join was on its way. A room unknown
                // before the join had no invite.
                //
                // This is somewhat of a workaround for our lack of
                // cryptographic membership. Later on we will decide if historic
                // room keys should be accepted based on this info. If a user
                // has accepted an invite and we receive a room key bundle
                // shortly after, we might accept it. If we don't do this, the
                // homeserver could trick us into accepting any historic room
                // key bundle. A doubt that ends in anything but joined clears
                // it again.
                if known && let Some(inviter) = inviter {
                    olm_machine.store().store_room_pending_key_bundle(room_id, &inviter).await?
                }
            } else if !in_doubt && previous != expected {
                // We are no longer joined to the room, so the invite acceptance
                // details are no longer relevant.
                olm_machine.store().clear_room_pending_key_bundle(room_id).await?
            }
        }
        #[cfg(not(feature = "e2e-encryption"))]
        {
            // suppress unused argument warning
            let _ = inviter;
        }

        // The stream that brought the change itself before this answer is
        // past it: what it sends after is news.
        let echo = echo.filter(|_| previous == expected);
        let action = MembershipAction { expected, stamp, echo };
        room.update_and_save_room_info_with_store_guard(store_guard, |mut info| {
            info.membership_action = Some(action);
            let mut reasons = RoomInfoNotableUpdateReasons::empty();
            if in_doubt {
                debug!(?room_id, ?expected, state = ?previous, "Own membership in doubt");
                info.membership_doubt.get_or_insert_with(MembershipDoubt::default);
                reasons |= RoomInfoNotableUpdateReasons::MEMBERSHIP_DOUBT;
            } else if info.membership_doubt.take().is_some() {
                // This answer is newer than anything a doubt was about.
                reasons |= RoomInfoNotableUpdateReasons::MEMBERSHIP_DOUBT;
            }
            if previous != expected {
                info.set_state(expected);
                info.mark_state_partially_synced();
                info.mark_members_missing(); // the own member event changed
                reasons |= RoomInfoNotableUpdateReasons::MEMBERSHIP;
            }
            (info, reasons)
        })
        .await?;

        Ok(room)
    }

    /// Get a lock to the state store, with an exclusive access.
    ///
    /// It doesn't give an access to the state store itself. It's rather a lock
    /// to synchronise all accesses to the state store.
    pub fn state_store_lock(&self) -> &Mutex<()> {
        self.state_store.lock()
    }

    /// Receive a response from a sync call.
    ///
    /// # Arguments
    ///
    /// * `response` - The response that we received after a successful sync.
    #[instrument(skip_all)]
    pub async fn receive_sync_response(
        &self,
        response: api::sync::sync_events::v3::Response,
    ) -> Result<SyncResponse> {
        self.receive_sync_response_with_requested_required_states(
            response,
            &RequestedRequiredStates::default(),
        )
        .await
    }

    /// Receive a response from a sync call, with the requested required state
    /// events.
    ///
    /// # Arguments
    ///
    /// - `response` - The response that we received after a successful sync.
    /// - `requested_required_states` - The requested required state events.
    pub async fn receive_sync_response_with_requested_required_states(
        &self,
        response: api::sync::sync_events::v3::Response,
        requested_required_states: &RequestedRequiredStates,
    ) -> Result<SyncResponse> {
        self.receive_sync_response_noting(response, requested_required_states, &mut |_| {}).await
    }

    /// Changed for Dirac: [`Self::receive_sync_response_with_requested_required_states`],
    /// calling `stored` with the response's room updates as soon as the
    /// stores hold the response and the room infos in memory show it: from
    /// then on, the response is taken in even if what follows fails or is
    /// cancelled, and the sync token has moved past it.
    pub async fn receive_sync_response_noting(
        &self,
        response: api::sync::sync_events::v3::Response,
        requested_required_states: &RequestedRequiredStates,
        stored: &mut (dyn FnMut(&RoomUpdates) + Send),
    ) -> Result<SyncResponse> {
        // The server might respond multiple times with the same sync token, in
        // that case we already received this response and there's nothing to
        // do.
        if self.state_store.sync_token.read().await.as_ref() == Some(&response.next_batch) {
            info!("Got the same sync response twice");
            return Ok(SyncResponse::default());
        }

        let _time = timer!(Level::INFO, "Processing a sync response");

        // Acquire the state store lock and hold on to it while processing the
        // sync response below.
        let state_store_guard = self.state_store_lock().lock().await;

        let user_id = self
            .session_meta()
            .expect("Sync shouldn't run without an authenticated user")
            .user_id
            .to_owned();

        #[cfg(feature = "e2e-encryption")]
        let olm_machine = self.olm_machine().await;

        let mut context = Context::new(StateChanges::new(response.next_batch.clone()));

        #[cfg(feature = "e2e-encryption")]
        let processors::e2ee::to_device::Output { processed_to_device_events: to_device } =
            processors::e2ee::to_device::from_sync_v2(
                &response,
                olm_machine.as_ref(),
                &self.decryption_settings,
            )
            .await?;

        #[cfg(not(feature = "e2e-encryption"))]
        let to_device = response
            .to_device
            .events
            .into_iter()
            .map(|raw| {
                use matrix_sdk_common::deserialized_responses::{
                    ProcessedToDeviceEvent, ToDeviceUnableToDecryptInfo,
                    ToDeviceUnableToDecryptReason,
                };
                use ruma::events::ToDeviceEventType;

                if let Ok(Some(event_type)) = raw.get_field::<ToDeviceEventType>("type") {
                    if event_type == ToDeviceEventType::RoomEncrypted {
                        ProcessedToDeviceEvent::UnableToDecrypt {
                            encrypted_event: raw,
                            utd_info: ToDeviceUnableToDecryptInfo {
                                reason: ToDeviceUnableToDecryptReason::EncryptionIsDisabled,
                            },
                        }
                    } else {
                        ProcessedToDeviceEvent::PlainText(raw)
                    }
                } else {
                    // Exclude events with no type
                    ProcessedToDeviceEvent::Invalid(raw)
                }
            })
            .collect();

        let mut ambiguity_cache = AmbiguityCache::new(self.state_store.inner.clone());
        let mut avatar_cache = AvatarCache::new(self.state_store.inner.clone());

        let global_account_data_processor =
            processors::account_data::global(&response.account_data.events);

        let push_rules = self.get_push_rules(&global_account_data_processor).await?;

        let mut room_updates = RoomUpdates::default();
        let mut notifications = Default::default();

        #[cfg(feature = "e2e-encryption")]
        let e2ee_context = processors::e2ee::E2EE::new(
            olm_machine.as_ref(),
            &self.decryption_settings,
            self.handle_verification_events,
        );

        for (room_id, joined_room) in response.rooms.join {
            let joined_room_update = processors::room::sync_v2::update_joined_room(
                &mut context,
                processors::room::RoomCreationData::new(
                    &room_id,
                    requested_required_states,
                    &mut ambiguity_cache,
                    &mut avatar_cache,
                ),
                joined_room,
                processors::notification::Notification::new(
                    &push_rules,
                    &mut notifications,
                    &self.state_store,
                ),
                #[cfg(feature = "e2e-encryption")]
                &e2ee_context,
            )
            .await?;

            room_updates.joined.insert(room_id, joined_room_update);
        }

        for (room_id, left_room) in response.rooms.leave {
            let left_room_update = processors::room::sync_v2::update_left_room(
                &mut context,
                processors::room::RoomCreationData::new(
                    &room_id,
                    requested_required_states,
                    &mut ambiguity_cache,
                    &mut avatar_cache,
                ),
                left_room,
                processors::notification::Notification::new(
                    &push_rules,
                    &mut notifications,
                    &self.state_store,
                ),
                #[cfg(feature = "e2e-encryption")]
                &e2ee_context,
            )
            .await?;

            room_updates.left.insert(room_id, left_room_update);
        }

        for (room_id, invited_room) in response.rooms.invite {
            let invited_room_update = processors::room::sync_v2::update_invited_room(
                &mut context,
                &room_id,
                &user_id,
                invited_room,
                processors::notification::Notification::new(
                    &push_rules,
                    &mut notifications,
                    &self.state_store,
                ),
                #[cfg(feature = "e2e-encryption")]
                &e2ee_context,
            )
            .await?;

            room_updates.invited.insert(room_id, invited_room_update);
        }

        for (room_id, knocked_room) in response.rooms.knock {
            let knocked_room_update = processors::room::sync_v2::update_knocked_room(
                &mut context,
                &room_id,
                &user_id,
                knocked_room,
                processors::notification::Notification::new(
                    &push_rules,
                    &mut notifications,
                    &self.state_store,
                ),
                #[cfg(feature = "e2e-encryption")]
                &e2ee_context,
            )
            .await?;

            room_updates.knocked.insert(room_id, knocked_room_update);
        }

        let members_updates =
            processors::members_updates::collect(&context.state_changes, &self.state_store).await;

        global_account_data_processor.apply(&mut context, &self.state_store).await;

        context.state_changes.presence = response
            .presence
            .events
            .iter()
            .filter_map(|e| {
                let event = e.deserialize().ok()?;
                Some((event.sender, e.clone()))
            })
            .collect();

        context.state_changes.ambiguity_maps = ambiguity_cache.cache;

        processors::changes::save_and_apply_noting(
            context,
            &self.state_store,
            &state_store_guard,
            &self.ignore_user_list_changes,
            Some(response.next_batch.clone()),
            || stored(&room_updates),
        )
        .await?;

        let mut context = Context::default();

        // Now that all the rooms information have been saved, update the
        // display name of the updated rooms (which relies on information stored
        // in the database).
        processors::room::display_name::update_for_rooms(
            &mut context,
            &room_updates,
            &self.state_store,
        )
        .await;

        // Save the new display name updates if any.
        processors::changes::save_only(context, &self.state_store, &state_store_guard).await?;

        processors::members_updates::send(members_updates, &self.state_store);

        // Release the state store lock
        drop(state_store_guard);

        let response = SyncResponse {
            rooms: room_updates,
            presence: response.presence.events,
            account_data: response.account_data.events,
            to_device,
            notifications,
        };

        Ok(response)
    }

    /// Receive a get member events response and convert it to a deserialized
    /// `MembersResponse`
    ///
    /// This client-server request must be made without filters to make sure all
    /// members are received. Otherwise, an error is returned.
    ///
    /// # Arguments
    ///
    /// - `room_id` - The room id this response belongs to.
    /// - `response` - The raw response that was received from the server.
    ///
    /// Changed for Dirac: for tests and benchmarks only. Not knowing when the
    /// list was asked for, it marks it complete even when a change came
    /// since: [`Self::receive_all_members_since`] is the way to take one in.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[instrument(skip_all, fields(?room_id))]
    pub async fn receive_all_members(
        &self,
        room_id: &RoomId,
        request: &api::membership::get_member_events::v3::Request,
        response: &api::membership::get_member_events::v3::Response,
    ) -> Result<()> {
        self.receive_members(room_id, None, request, response).await?;
        Ok(())
    }

    /// Changed for Dirac: takes in a full member list for a request sent
    /// for `room` after `ticket` was taken. A member list the homeserver put
    /// together before a later change of the account's own membership, or
    /// for a room forgotten and known again since, would bring back what
    /// that change replaced: it is not taken in, and `false` is returned.
    ///
    /// `asked_at` is the store's [`SaveLockedStateStore::save_counter`] read
    /// before the request was sent: a member event a sync saved after it is
    /// newer than the list and is kept as it is. A list with an event that
    /// cannot be read is incomplete and is not taken in either (`false`).
    /// A user the store has joined or invited, whom the list does not name
    /// at all, is removed.
    ///
    /// `asked_moment` is [`Room::members_moment`] read before the request
    /// was sent: a list asked for before the members were marked missing
    /// since (a sync showed a membership change only in its timeline, whose
    /// event is not stored, or a change of the member counts) may lack that
    /// change. It is taken in, as it is newer than what is stored, but the
    /// members stay marked missing, and `false` is returned.
    pub async fn receive_all_members_since(
        &self,
        room: &Room,
        ticket: MembershipTicket,
        asked_at: u64,
        asked_moment: u64,
        request: &api::membership::get_member_events::v3::Request,
        response: &api::membership::get_member_events::v3::Response,
    ) -> Result<bool> {
        self.receive_members(
            room.room_id(),
            Some((room, ticket, asked_at, asked_moment)),
            request,
            response,
        )
        .await
    }

    /// Changed for Dirac: takes in the member event of `user_id` alone, as the
    /// homeserver gave it to a request for `room` sent after `ticket` and
    /// `asked_at` were read (see [`Self::receive_all_members_since`]). What a
    /// sync brought of them meanwhile stays.
    ///
    /// Returns `false` for an answer that is not their member event.
    pub async fn receive_member(
        &self,
        room: &Room,
        user_id: &UserId,
        ticket: MembershipTicket,
        asked_at: u64,
        event: &Raw<RoomMemberEvent>,
    ) -> Result<bool> {
        let room_id = room.room_id();
        let Ok(member) = event.deserialize() else { return Ok(false) };
        if member.state_key() != user_id || member.room_id() != room_id {
            return Ok(false);
        }
        let mut context = Context::default();
        {
            let state_store_guard = self.state_store_lock().lock().await;
            if self.state_store.room(room_id).is_none()
                || self.state_store.own_memberships.lock().changed_since(room_id, ticket)
                || self.state_store.member_saved_since(room_id, user_id.as_str(), asked_at)
            {
                return Ok(true);
            }
            #[cfg(feature = "e2e-encryption")]
            if is_member_active(member.membership()) {
                processors::e2ee::tracked_users::update(
                    self.olm_machine().await.as_ref(),
                    room.encryption_state(),
                    &BTreeSet::from([user_id.to_owned()]),
                )
                .await?;
            }
            let event_type = member.event_type();
            let member: SyncRoomMemberEvent = member.into();
            // Changed for Dirac: a newer name a sync told since stays.
            let sent = member.origin_server_ts();
            let joined = *member.membership() == ruma::events::room::member::MembershipState::Join;
            if !(joined && self.state_store.keeps_profile(room_id, user_id, asked_at, sent)) {
                let mut ambiguity_cache = AmbiguityCache::new(self.state_store.inner.clone());
                ambiguity_cache.handle_event(&context.state_changes, room_id, &member).await?;
                context.state_changes.ambiguity_maps = ambiguity_cache.cache;
                processors::profiles::upsert_or_delete(&mut context, room_id, &member);
            }
            context
                .state_changes
                .state
                .entry(room_id.to_owned())
                .or_default()
                .entry(event_type)
                .or_default()
                .insert(user_id.to_string(), event.clone().cast());
            processors::changes::save_and_apply(
                context,
                &self.state_store,
                &state_store_guard,
                &self.ignore_user_list_changes,
                None,
            )
            .await?;
            // As a list, for this user: a sync sent before this may bring back
            // what it says no longer.
            let received = self.state_store.own_memberships.lock().tick();
            room.note_member_received(user_id, received);
        }
        let _ = room.room_member_updates_sender.send(RoomMembersUpdate::Partial {
            user_ids: BTreeSet::from([user_id.to_owned()]),
            power_levels_changed: false,
        });
        Ok(true)
    }

    async fn receive_members(
        &self,
        room_id: &RoomId,
        asked: Option<(&Room, MembershipTicket, u64, u64)>,
        request: &api::membership::get_member_events::v3::Request,
        response: &api::membership::get_member_events::v3::Response,
    ) -> Result<bool> {
        // Added for Dirac: a list may leave out those who left. No name is
        // told apart by them, and whoever is stored as here and not named is
        // gone.
        let without_departed = request.not_membership == Some(Membership::Leave);
        if request.membership.is_some()
            || request.not_membership.is_some() && !(without_departed && asked.is_some())
            || request.at.is_some()
        {
            // This function assumes all members are loaded at once to optimise
            // how display name disambiguation works. Using it with partial
            // member list results would produce incorrect disambiguated display
            // name entries
            return Err(Error::InvalidReceiveMembersParameters);
        }

        let Some(room) = self.state_store.room(room_id) else {
            // The room is unknown to us: leave early.
            return Ok(false);
        };

        let mut context = Context::default();

        #[cfg(feature = "e2e-encryption")]
        let mut user_ids = BTreeSet::new();

        let mut ambiguity_map: HashMap<DisplayName, BTreeSet<OwnedUserId>> = Default::default();

        use ruma::events::room::member::MembershipState as Membership;

        use crate::RoomMemberships as Memberships;

        // Changed for Dirac: every user the list names, whatever their
        // membership, see below.
        let mut named: BTreeSet<OwnedUserId> = BTreeSet::new();
        let mut listed_memberships: BTreeMap<String, Membership> = BTreeMap::new();
        let mut joined_at = BTreeMap::new();
        // Who goes by the first part of their ID.
        let mut nameless: BTreeSet<OwnedUserId> = BTreeSet::new();

        for raw_event in &response.chunk {
            let member = match raw_event.deserialize() {
                Ok(ev) => ev,
                Err(e) => {
                    let event_id: Option<String> = raw_event.get_field("event_id").ok().flatten();
                    debug!(event_id, "Failed to deserialize member event: {e}");
                    // Changed for Dirac: a list with a member this client
                    // cannot read says nothing sure about that member: it is
                    // incomplete and is not taken in.
                    if asked.is_some() {
                        return Ok(false);
                    }
                    continue;
                }
            };
            named.insert(member.state_key().to_owned());
            listed_memberships.insert(member.state_key().to_string(), member.membership().clone());
            if *member.membership() == Membership::Join {
                joined_at.insert(member.state_key().to_owned(), member.origin_server_ts());
            }

            // TODO: All the actions in this loop used to be done only when the
            // membership event was not in the store before. This was changed
            // with the new room API, because e.g. leaving a room makes members
            // events outdated and they need to be fetched by `members`.
            // Therefore, they need to be overwritten here, even if they exist.
            // However, this makes a new problem occur where setting the member
            // events here potentially races with the sync. See [#1205].
            //
            // [#1205]: https://github.com/matrix-org/matrix-rust-sdk/issues/1205

            #[cfg(feature = "e2e-encryption")]
            match member.membership() {
                MembershipState::Join | MembershipState::Invite => {
                    user_ids.insert(member.state_key().to_owned());
                }
                _ => (),
            }

            if let StateEvent::Original(e) = &member
                && is_member_active(&e.content.membership)
                && let Some(d) = &e.content.displayname
            {
                let display_name = DisplayName::new(d);
                ambiguity_map.entry(display_name).or_default().insert(member.state_key().clone());
            }

            if is_member_active(member.membership())
                && !matches!(&member, StateEvent::Original(e) if e.content.displayname.is_some())
            {
                nameless.insert(member.state_key().clone());
            }

            let event_type = member.event_type();
            let state_key = member.state_key().to_string();

            let sync_member: SyncRoomMemberEvent = member.into();
            processors::profiles::upsert_or_delete(&mut context, room_id, &sync_member);

            context
                .state_changes
                .state
                .entry(room_id.to_owned())
                .or_default()
                .entry(event_type)
                .or_default()
                .insert(state_key, raw_event.clone().cast());
        }

        context.state_changes.ambiguity_maps.insert(room_id.to_owned(), ambiguity_map);

        let behind = {
            let state_store_guard = self.state_store_lock().lock().await;

            // Changed for Dirac: nothing of a list put together before the
            // account's own membership changed, or asked for another room of
            // this ID, is taken in.
            if let Some((asked, ticket, asked_at, _)) = asked {
                let current = self.state_store.room(room_id).is_some_and(|current| {
                    current
                        .room_member_updates_sender
                        .same_channel(&asked.room_member_updates_sender)
                });
                if !current
                    || self.state_store.own_memberships.lock().changed_since(room_id, ticket)
                {
                    debug!(?room_id, "The membership changed while the member list was asked for");
                    return Ok(false);
                }

                // Changed for Dirac: a member event a sync saved after the
                // list was asked for is newer than the list's: it stays.
                let newer: Vec<String> = named
                    .iter()
                    .map(|user| user.to_string())
                    .filter(|key| self.state_store.member_saved_since(room_id, key, asked_at))
                    .collect();
                if !newer.is_empty() {
                    // Which of the two came first is not known: where they
                    // disagree on the membership, the list is not taken in,
                    // and a later one decides.
                    #[derive(serde::Deserialize)]
                    struct Stored {
                        content: StoredContent,
                    }
                    #[derive(serde::Deserialize)]
                    struct StoredContent {
                        membership: Membership,
                    }
                    let keys: Vec<&str> = newer.iter().map(String::as_str).collect();
                    let stored = self
                        .state_store
                        .get_state_events_for_keys(room_id, StateEventType::RoomMember, &keys)
                        .await?;
                    let mut stored_memberships = BTreeMap::new();
                    for raw in stored {
                        let json = match &raw {
                            crate::deserialized_responses::RawAnySyncOrStrippedState::Sync(raw) => {
                                raw.json().get()
                            }
                            crate::deserialized_responses::RawAnySyncOrStrippedState::Stripped(
                                raw,
                            ) => raw.json().get(),
                        };
                        let key = match &raw {
                            crate::deserialized_responses::RawAnySyncOrStrippedState::Sync(raw) => {
                                raw.get_field::<String>("state_key").ok().flatten()
                            }
                            crate::deserialized_responses::RawAnySyncOrStrippedState::Stripped(
                                raw,
                            ) => raw.get_field::<String>("state_key").ok().flatten(),
                        };
                        if let (Some(key), Ok(event)) = (key, serde_json::from_str::<Stored>(json))
                        {
                            stored_memberships.insert(key, event.content.membership);
                        }
                    }
                    if newer
                        .iter()
                        .any(|key| stored_memberships.get(key) != listed_memberships.get(key))
                    {
                        debug!(
                            ?room_id,
                            "A sync changed a membership while the member list was asked for"
                        );
                        return Ok(false);
                    }
                    debug!(?room_id, ?newer, "Keeping member events newer than the member list");
                    if let Some(members) = context
                        .state_changes
                        .state
                        .get_mut(room_id)
                        .and_then(|events| events.get_mut(&StateEventType::RoomMember))
                    {
                        for key in &newer {
                            members.remove(key);
                        }
                    }
                    if let Some(profiles) = context.state_changes.profiles.get_mut(room_id) {
                        profiles.retain(|user, _| !newer.contains(&user.to_string()));
                    }
                    if let Some(profiles) =
                        context.state_changes.profiles_to_delete.get_mut(room_id)
                    {
                        profiles.retain(|user| !newer.contains(&user.to_string()));
                    }
                }

                // Added for Dirac: so does a newer name or picture a timeline
                // alone told since. Whose profile stays is compared with the
                // others by the name in it, not by the one in the list.
                joined_at.retain(|user, sent| {
                    newer.contains(&user.to_string())
                        || self.state_store.keeps_profile(room_id, user, asked_at, *sent)
                });
                if !joined_at.is_empty() {
                    if let Some(profiles) = context.state_changes.profiles.get_mut(room_id) {
                        profiles.retain(|user, _| !joined_at.contains_key(user));
                    }
                    let kept: Vec<OwnedUserId> = joined_at.into_keys().collect();
                    let kept = self.state_store.get_profiles(room_id, &kept).await?;
                    let names =
                        context.state_changes.ambiguity_maps.entry(room_id.to_owned()).or_default();
                    names.retain(|_, users| {
                        users.retain(|user| !kept.contains_key(&**user));
                        !users.is_empty()
                    });
                    nameless.retain(|user| !kept.contains_key(&**user));
                    for (user, profile) in kept {
                        let name = profile.content.displayname;
                        let name = DisplayName::new(name.as_deref().unwrap_or(user.localpart()));
                        // The set replaces the stored one: it has everyone.
                        let same = nameless
                            .iter()
                            .filter(|user| DisplayName::new(user.localpart()) == name)
                            .cloned()
                            .collect::<Vec<_>>();
                        let users = names.entry(name).or_default();
                        users.insert(user.to_owned());
                        users.extend(same);
                    }
                }

                // Changed for Dirac: the list names everyone with a
                // membership in the room. Absence also contradicts a join
                // or invite saved while the list was in flight. As above,
                // neither answer is known to be newer in that case.
                let gone: Vec<OwnedUserId> = self
                    .state_store
                    .get_user_ids(room_id, Memberships::ACTIVE)
                    .await?
                    .into_iter()
                    .filter(|user| !named.contains(user))
                    .collect();
                // Added for Dirac: a list without the account itself, which is
                // in the room, is not the whole list.
                if without_departed && gone.iter().any(|user| user == room.own_user_id()) {
                    debug!(?room_id, "The member list does not have the account itself");
                    return Ok(false);
                }
                if gone.iter().any(|user| {
                    self.state_store.member_saved_since(room_id, user.as_str(), asked_at)
                }) {
                    return Ok(false);
                }
                if !gone.is_empty() {
                    debug!(?room_id, ?gone, "Removing members the full member list does not name");
                    context
                        .state_changes
                        .members_to_remove
                        .entry(room_id.to_owned())
                        .or_default()
                        .extend(gone);
                }
            }

            #[cfg(feature = "e2e-encryption")]
            processors::e2ee::tracked_users::update(
                self.olm_machine().await.as_ref(),
                room.encryption_state(),
                &user_ids,
            )
            .await?;

            // Changed for Dirac: a list asked for before the members were
            // marked missing since leaves them so, see
            // `Self::receive_all_members_since()`.
            // Changed for Dirac: decided on the copy that is saved, so that a
            // mark made outside the state store's lock before it was taken is
            // in it (see `Room::mark_members_missing`); one made after is
            // taken in when it is saved and applied.
            let mut room_info = room.clone_info();
            let behind = asked.is_some_and(|(_, _, _, moment)| {
                room_info.members_missing_since(moment) || room.members_marked_at() > moment
            });
            if behind {
                debug!(
                    ?room_id,
                    "The members were marked missing while the member list was asked for"
                );
            }

            if !behind {
                room_info.mark_members_synced();
            }
            room_info.departed_listed |= !without_departed;
            context.state_changes.add_room(room_info);

            processors::changes::save_and_apply(
                context,
                &self.state_store,
                &state_store_guard,
                &self.ignore_user_list_changes,
                None,
            )
            .await?;
            // Order this list against sync requests, including retries of
            // an older position. A tick does not change any own membership.
            let received = self.state_store.own_memberships.lock().tick();
            room.note_members_list_received(received);
            room.note_list_of(!without_departed);
            // Changed for Dirac: see `Room::members_usable_since()`.
            if let Some((_, _, _, moment)) = asked {
                room.note_members_list_asked(moment);
            }
            // Changed for Dirac: a copy of the info taken before this list
            // and saved after it keeps that it is whole, see
            // `Room::members_complete_as_of`.
            if let Some((_, _, _, moment)) = asked
                && !behind
            {
                room.note_members_complete_as_of(moment);
                // The joins no event told of are in it: one told after it is
                // another, and must not hide a missing leave.
                room.note_untold_joins(0);
            }
            behind
        };

        let _ = room.room_member_updates_sender.send(RoomMembersUpdate::FullReload);

        #[cfg(feature = "e2e-encryption")]
        if let Some(olm) = self.olm_machine().await.as_ref() {
            // With the introduction of MSC4268, it is no longer sufficient to
            // check for changes to session recipients when we send a message,
            // since we may miss join/leave pairs in our view of the room state.
            // Instead, we should rotate the room key whenever we fully reload
            // the member list as a precaution.
            //
            // Changed for Dirac: kept as upstream has it. A full reload only
            // follows a member list left incomplete (a sync gap, a new
            // subscription, a membership the client could not follow), and
            // the final list cannot show who joined, got the key's history and
            // left in between.
            tracing::debug!("Rotating room key due to full member list reload");
            if let Err(e) = olm.discard_room_key(room_id).await {
                tracing::warn!("Error discarding room key: {e:?}");
            }
        }

        Ok(!behind)
    }

    /// Receive a successful filter upload response, the filter id will be
    /// stored under the given name in the store.
    ///
    /// The filter id can later be retrieved with the [`get_filter`] method.
    ///
    /// # Arguments
    ///
    /// - `filter_name` - The name that should be used to persist the filter id
    ///   in the store.
    ///
    /// - `response` - The successful filter upload response containing the
    ///   filter id.
    ///
    /// [`get_filter`]: #method.get_filter
    pub async fn receive_filter_upload(
        &self,
        filter_name: &str,
        response: &api::filter::create_filter::v3::Response,
    ) -> Result<()> {
        Ok(self
            .state_store
            .set_kv_data(
                StateStoreDataKey::Filter(filter_name),
                StateStoreDataValue::Filter(response.filter_id.clone()),
            )
            .await?)
    }

    /// Get the filter id of a previously uploaded filter.
    ///
    /// _Note_: A filter will first need to be uploaded and persisted using
    /// [`receive_filter_upload`].
    ///
    /// # Arguments
    ///
    /// - `filter_name` - The name of the filter that was previously used to
    ///   persist the filter.
    ///
    /// [`receive_filter_upload`]: #method.receive_filter_upload
    pub async fn get_filter(&self, filter_name: &str) -> StoreResult<Option<String>> {
        let filter = self
            .state_store
            .get_kv_data(StateStoreDataKey::Filter(filter_name))
            .await?
            .map(|d| d.into_filter().expect("State store data not a filter"));

        Ok(filter)
    }

    /// Get a to-device request that will share a room key with users in a room.
    #[cfg(feature = "e2e-encryption")]
    pub async fn share_room_key(&self, room_id: &RoomId) -> Result<Vec<Arc<ToDeviceRequest>>> {
        match self.olm_machine().await.as_ref() {
            Some(o) => {
                let Some(room) = self.get_room(room_id) else {
                    return Err(Error::InsufficientData);
                };

                let history_visibility = room.history_visibility_or_default();
                let Some(room_encryption_event) = room.encryption_settings() else {
                    return Err(Error::EncryptionNotEnabled);
                };

                let members = self.room_key_recipients(&room).await?;

                let Some(settings) = EncryptionSettings::from_possibly_redacted(
                    room_encryption_event,
                    history_visibility,
                    self.room_key_recipient_strategy.clone(),
                ) else {
                    return Err(Error::EncryptionNotEnabled);
                };

                Ok(o.share_room_key(room_id, members.iter().map(Deref::deref), settings).await?)
            }
            None => panic!("Olm machine wasn't started"),
        }
    }

    /// Changed for Dirac: the users a room key of the room goes to now, as
    /// [`BaseClient::share_room_key`] shares it: the joined members, and the
    /// invited ones too unless the history is visible to joined members
    /// only. Olm sessions are made with these users' devices only.
    #[cfg(feature = "e2e-encryption")]
    pub async fn room_key_recipients(&self, room: &Room) -> Result<Vec<OwnedUserId>> {
        // Don't share the group session with members that are invited
        // if the history visibility is set to `Joined`
        let filter = if room.history_visibility_or_default() == HistoryVisibility::Joined {
            RoomMemberships::JOIN
        } else {
            RoomMemberships::ACTIVE
        };
        Ok(self.state_store.get_user_ids(room.room_id(), filter).await?)
    }

    /// Get the room with the given room id.
    ///
    /// # Arguments
    ///
    /// * `room_id` - The id of the room that should be fetched.
    pub fn get_room(&self, room_id: &RoomId) -> Option<Room> {
        self.state_store.room(room_id)
    }

    /// Applies what the homeserver said of the account's membership of a
    /// room (`said`), asked outside the sync after `ticket` was taken, as the
    /// truth, through the paths the sync takes: the room's state, the
    /// account's own member event (member lists, display names, tracked users
    /// of an encrypted room) or the invitation's stripped state. Ends the
    /// room's doubt ([`RoomInfo::membership_doubt`]) and records the answer
    /// as the room's latest own membership change
    /// ([`RoomInfo::membership_action`]), so that a sync response sent before
    /// it cannot undo it. A room the homeserver has no membership of, or one
    /// kept only to hold a doubt that the account is not in, is forgotten
    /// (again). A pending acceptance of the room's
    /// history keys is cleared unless the answer is joined.
    ///
    /// Changes nothing, and returns `false`, if the account's membership of
    /// the room changed after `ticket` (by the sync or by this client), the
    /// room is not this client's room of that ID, or `still_valid`, called
    /// under the lock the sync writes under, says no: the caller asks again.
    /// Fails, changing nothing, if a member event is not the account's own.
    /// Nothing is sent to the homeserver.
    ///
    /// [`RoomInfo::membership_action`]: crate::RoomInfo::membership_action
    /// [`RoomInfo::membership_doubt`]: crate::RoomInfo::membership_doubt
    pub async fn settle_own_membership(
        &self,
        room: &Room,
        ticket: MembershipTicket,
        said: ServerMembership,
        still_valid: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let room_id = room.room_id();
        let user_id = room.own_user_id().to_owned();
        let mut state_events = Vec::new();
        let mut stripped = None;
        match &said {
            ServerMembership::Joined(Some(raw))
            | ServerMembership::Left(Some(raw))
            | ServerMembership::Banned(Some(raw)) => {
                let event = RawStateEventWithKeys::try_from_raw_state_event(raw.clone())
                    .filter(|event| {
                        event.event_type == StateEventType::RoomMember
                            && event.state_key == user_id.as_str()
                    })
                    .ok_or(Error::InsufficientData)?;
                state_events.push(event);
            }
            ServerMembership::Invited(events) | ServerMembership::Knocked(events) => {
                stripped = Some(
                    events
                        .iter()
                        .cloned()
                        .filter_map(RawStateEventWithKeys::try_from_raw_state_event)
                        .collect::<Vec<_>>(),
                );
            }
            _ => {}
        }

        let guard = self.state_store_lock().lock().await;
        let current = self.state_store.room(room_id).is_some_and(|current| {
            current.room_member_updates_sender.same_channel(&room.room_member_updates_sender)
        });
        if !current
            || self.state_store.own_memberships.lock().changed_since(room_id, ticket)
            || !still_valid()
        {
            return Ok(false);
        }

        let state = said.state();
        let mut info = room.clone_info();
        let previous = info.state();
        let forgotten = info.membership_doubt.as_ref().is_some_and(|doubt| doubt.forgotten);

        #[cfg(feature = "e2e-encryption")]
        let olm_machine = self.olm_machine().await;
        #[cfg(feature = "e2e-encryption")]
        if state != RoomState::Joined
            && let Some(olm_machine) = olm_machine.as_ref()
        {
            olm_machine.store().clear_room_pending_key_bundle(room_id).await?
        }

        if matches!(said, ServerMembership::None)
            || (forgotten && matches!(state, RoomState::Left | RoomState::Banned))
        {
            // The homeserver has the room as forgotten, or it was forgotten
            // here and the account is not in it: it goes, as a forget, which
            // records the change and keeps a tombstone. Nothing stays of it,
            // so nothing says another membership than the homeserver's.
            self.state_store.forget_room_with_guard(&guard, room_id).await?;
            return Ok(true);
        }

        let stamp = {
            let mut own = self.state_store.own_memberships.lock();
            own.unbury(room_id);
            own.note_change(room_id)
        };

        let mut context = Context::default();
        let mut ambiguity_cache = AmbiguityCache::new(self.state_store.inner.clone());
        let mut avatar_cache = AvatarCache::new(self.state_store.inner.clone());
        #[cfg(feature = "e2e-encryption")]
        let mut new_user_ids = BTreeSet::new();
        #[cfg(not(feature = "e2e-encryption"))]
        let mut new_user_ids = ();

        if let Some(stripped) = stripped {
            if previous != state {
                info.set_state(state);
            }
            let push_rules = self.get_push_rules(&processors::account_data::global(&[])).await?;
            let mut notifications = Default::default();
            processors::state_events::stripped::dispatch_invite_or_knock(
                &mut context,
                stripped,
                room,
                &mut info,
                &user_id,
                processors::notification::Notification::new(
                    &push_rules,
                    &mut notifications,
                    &self.state_store,
                ),
            )
            .await?;
        } else {
            processors::state_events::sync::own_membership_and_update_room_state(
                &mut context,
                &user_id,
                &mut state_events,
                &mut info,
            );
            if info.state() != state {
                info.set_state(state);
            }
            #[cfg(feature = "experimental-encrypted-state-events")]
            let e2ee = processors::e2ee::E2EE::new(
                olm_machine.as_ref(),
                &self.decryption_settings,
                self.handle_verification_events,
            );
            processors::state_events::sync::dispatch(
                &mut context,
                state_events,
                &mut info,
                &mut ambiguity_cache,
                &mut avatar_cache,
                &mut new_user_ids,
                &self.state_store,
                #[cfg(feature = "experimental-encrypted-state-events")]
                &e2ee,
            )
            .await?;
        }

        #[cfg(feature = "e2e-encryption")]
        processors::e2ee::tracked_users::update_or_set_if_room_is_newly_encrypted(
            olm_machine.as_ref(),
            &new_user_ids,
            info.encryption_state(),
            room.encryption_state(),
            room_id,
            &self.state_store,
        )
        .await?;

        // An answer that came without the account's own member event leaves
        // none in place of a stored one that says otherwise: that one goes,
        // with its place in the member lists, and the member list is to be
        // fetched again. Nor is a room the account is not invited to or
        // knocking on left with the stripped state of an invitation.
        let contradicted = if matches!(
            said,
            ServerMembership::Joined(None)
                | ServerMembership::Left(None)
                | ServerMembership::Banned(None)
        ) {
            match self.state_store.get_member_event(room_id, &user_id).await? {
                Some(crate::deserialized_responses::RawMemberEvent::Sync(raw)) => raw
                    .deserialize()
                    .map_or(true, |event| RoomState::from(event.membership()) != state),
                Some(crate::deserialized_responses::RawMemberEvent::Stripped(_)) => true,
                None => false,
            }
        } else {
            false
        };
        if contradicted {
            context
                .state_changes
                .members_to_remove
                .entry(room_id.to_owned())
                .or_default()
                .push(user_id.clone());
        }
        if !matches!(state, RoomState::Invited | RoomState::Knocked) {
            context.state_changes.stripped_state_to_remove.insert(room_id.to_owned());
        }
        if previous != state || contradicted {
            info.mark_state_partially_synced();
            info.mark_members_missing(); // the own member event changed
        }
        info.membership_doubt = None;
        info.membership_action = Some(MembershipAction { expected: state, stamp, echo: None });
        context.state_changes.add_room(info);
        context.state_changes.ambiguity_maps = ambiguity_cache.cache;
        context.room_info_notable_updates.entry(room_id.to_owned()).or_default().insert(
            RoomInfoNotableUpdateReasons::MEMBERSHIP
                | RoomInfoNotableUpdateReasons::MEMBERSHIP_DOUBT,
        );
        processors::changes::save_and_apply(
            context,
            &self.state_store,
            &guard,
            &self.ignore_user_list_changes,
            None,
        )
        .await?;
        self.state_store.save_unsaved_tombstones().await?;
        Ok(true)
    }

    /// Forget the room with the given room ID.
    ///
    /// The room will be dropped from the room list and the store.
    ///
    /// # Arguments
    ///
    /// * `room_id` - The id of the room that should be forgotten.
    pub async fn forget_room(&self, room_id: &RoomId) -> Result<()> {
        // Forget the room in the state store.
        self.state_store.forget_room(room_id).await?;

        Ok(())
    }

    /// [`Self::forget_room`], for the answer to a forget sent after `ticket`
    /// was taken.
    ///
    /// If the sync changed the account's membership of the room while the
    /// forget was on its way (a new invitation, say), that change may be
    /// newer than the forget: the room is kept as the sync left it, marked as
    /// in doubt ([`RoomInfo::membership_doubt`], `forgotten`) for the
    /// homeserver to be asked, and forgotten once it says the account is not
    /// in it ([`Self::settle_own_membership`]). Returns whether the room was
    /// forgotten.
    ///
    /// [`RoomInfo::membership_doubt`]: crate::RoomInfo::membership_doubt
    pub async fn forget_room_since(
        &self,
        room_id: &RoomId,
        ticket: MembershipTicket,
    ) -> Result<bool> {
        let guard = self.state_store_lock().lock().await;
        let changed = self.state_store.own_memberships.lock().changed_since(room_id, ticket);
        if changed && let Some(room) = self.state_store.room(room_id) {
            debug!(?room_id, "The sync changed the membership while the room was forgotten");
            room.update_and_save_room_info_with_store_guard(&guard, |mut info| {
                info.membership_doubt.get_or_insert_with(MembershipDoubt::default).forgotten = true;
                (info, RoomInfoNotableUpdateReasons::MEMBERSHIP_DOUBT)
            })
            .await?;
            return Ok(false);
        }
        self.state_store.forget_room_with_guard(&guard, room_id).await?;
        Ok(true)
    }

    /// Get the olm machine.
    #[cfg(feature = "e2e-encryption")]
    pub async fn olm_machine(&self) -> RwLockReadGuard<'_, Option<OlmMachine>> {
        self.olm_machine.read().await
    }

    /// Get the push rules.
    ///
    /// Gets the push rules previously processed, otherwise get them from the
    /// store. As a fallback, uses [`Ruleset::server_default`] if the user is
    /// logged in.
    pub(crate) async fn get_push_rules(
        &self,
        global_account_data_processor: &processors::account_data::Global,
    ) -> Result<Ruleset> {
        let _timer = timer!(Level::TRACE, "get_push_rules");
        if let Some(event) = global_account_data_processor
            .push_rules()
            .and_then(|ev| ev.deserialize_as_unchecked::<PushRulesEvent>().ok())
        {
            Ok(event.content.global)
        } else if let Some(event) = self
            .state_store
            .get_account_data_event_static::<PushRulesEventContent>()
            .await?
            .and_then(|ev| ev.deserialize().ok())
        {
            Ok(event.content.global)
        } else if let Some(session_meta) = self.state_store.session_meta() {
            Ok(Ruleset::server_default(&session_meta.user_id))
        } else {
            Ok(Ruleset::new())
        }
    }

    /// Gets the ignore user list.
    ///
    /// Retrieves the ignored users from the state store, returning an empty
    /// list if no ignored user list has been stored.
    async fn get_ignore_user_list(&self) -> Result<Vec<OwnedUserId>> {
        let Some(raw) =
            self.state_store.get_account_data_event_static::<IgnoredUserListEventContent>().await?
        else {
            return Ok(Vec::new());
        };

        let event = raw.deserialize()?;

        Ok(event.content.ignored_users.into_keys().collect())
    }

    /// Returns a subscriber that publishes an event every time the ignore user
    /// list changes
    pub fn subscribe_to_ignore_user_list_changes(&self) -> Subscriber<Vec<OwnedUserId>> {
        self.ignore_user_list_changes.subscribe()
    }

    /// Returns a new receiver that gets future room info notable updates.
    ///
    /// Learn more by reading the [`RoomInfoNotableUpdate`] type.
    pub fn room_info_notable_update_receiver(&self) -> broadcast::Receiver<RoomInfoNotableUpdate> {
        self.state_store.room_info_notable_update_sender.subscribe()
    }

    /// Returns a receiver of the user IDs whose global profile changed during a
    /// sync. Consumers can use this as a trigger to e.g. merge any global
    /// fields into a user's room profile.
    ///
    /// Requires the Profiles sliding sync extension to be enabled.
    pub fn subscribe_to_global_profile_updates(
        &self,
    ) -> broadcast::Receiver<BTreeSet<OwnedUserId>> {
        self.global_profile_updates_sender.subscribe()
    }

    /// Our own global profile has been updated.
    ///
    /// Updates the internal and cached state accordingly, so the change is
    /// observable before the next sync reflects it.
    ///
    /// **Note:** This method should only be called when global profile syncing
    /// is enabled.
    pub async fn own_profile_updated(&self, update: UserProfileUpdate) -> Result<()> {
        let own_user_id = self.session_meta().ok_or(Error::InsufficientData)?.user_id.clone();
        let state_store_guard = self.state_store_lock().lock().await;

        let mut changes = StateChanges::default();
        changes.global_profiles.insert(own_user_id.clone(), update);

        let members_updates =
            processors::members_updates::collect(&changes, &self.state_store).await;

        self.state_store.save_changes_with_guard(&state_store_guard, &changes).await?;

        processors::members_updates::send(members_updates, &self.state_store);

        self.notify_global_profile_updates(BTreeSet::from([own_user_id]), &state_store_guard)
    }

    /// Receive global profiles fetched from the homeserver outside of a sync,
    /// e.g. via MSC4536, along with any users whose global profiles need to
    /// be marked as unavailable.
    ///
    /// Updates the internal and cached state accordingly, and notifies any
    /// subscribers of the changed user IDs.
    ///
    /// **Note:** This method should only be called when global profile syncing
    /// is enabled.
    #[cfg(feature = "unstable-msc4536")]
    pub async fn receive_fetched_global_profiles(
        &self,
        profiles: BTreeMap<OwnedUserId, UserProfileUpdate>,
        unavailable_profiles: BTreeMap<OwnedUserId, MilliSecondsSinceUnixEpoch>,
    ) -> Result<()> {
        if profiles.is_empty() && unavailable_profiles.is_empty() {
            return Ok(());
        }

        let state_store_guard = self.state_store_lock().lock().await;
        let user_ids = profiles.keys().cloned().collect();

        let changes = StateChanges {
            global_profiles: profiles,
            unavailable_global_profiles: unavailable_profiles,
            ..Default::default()
        };

        let members_updates =
            processors::members_updates::collect(&changes, &self.state_store).await;

        self.state_store.save_changes_with_guard(&state_store_guard, &changes).await?;

        processors::members_updates::send(members_updates, &self.state_store);

        self.notify_global_profile_updates(user_ids, &state_store_guard)
    }

    /// Notify the rest of the SDK that the global profiles of the given users
    /// changed in the store.
    ///
    /// Broadcasts the changed user IDs, and nudges the `RoomInfo` of any room
    /// where one of them is a hero so the hero fields are re-read.
    pub(crate) fn notify_global_profile_updates(
        &self,
        user_ids: BTreeSet<OwnedUserId>,
        #[cfg_attr(not(feature = "unstable-msc4426"), allow(unused_variables))]
        state_store_guard: &MutexGuard<'_, ()>,
    ) -> Result<()> {
        if user_ids.is_empty() {
            return Ok(());
        }

        // Nudge `RoomInfo` so hero status/call fields are re-read.
        #[cfg(feature = "unstable-msc4426")]
        for room in self.state_store.rooms_matching(|room| room.has_hero_in(&user_ids)) {
            room.update_room_info_with_store_guard(state_store_guard, |room_info| {
                (room_info, RoomInfoNotableUpdateReasons::HEROES)
            })
            .map_err(crate::StoreError::from)?;
        }

        let _ = self.global_profile_updates_sender.send(user_ids);

        Ok(())
    }

    /// Checks whether the provided `user_id` belongs to an ignored user.
    pub async fn is_user_ignored(&self, user_id: &UserId) -> bool {
        match self.state_store.get_account_data_event_static::<IgnoredUserListEventContent>().await
        {
            Ok(Some(raw_ignored_user_list)) => match raw_ignored_user_list.deserialize() {
                Ok(current_ignored_user_list) => {
                    current_ignored_user_list.content.ignored_users.contains_key(user_id)
                }
                Err(error) => {
                    warn!(?error, "Failed to deserialize the ignored user list event");
                    false
                }
            },
            Ok(None) => false,
            Err(error) => {
                warn!(?error, "Could not get the ignored user list from the state store");
                false
            }
        }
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
        let result = match self.olm_machine().await.as_ref() {
            Some(machine) => {
                machine.store().get_pending_key_bundle_details_for_room(room_id).await?
            }
            None => None,
        };
        Ok(result)
    }

    /// Close all stores, releasing database connections and file locks.
    ///
    /// In-flight operations will complete before this returns.
    pub async fn close_stores(&self) -> Result<()> {
        self.state_store.close().await?;
        self.event_cache_store.close().await.map_err(Error::EventCacheStore)?;
        self.media_store.close().await.map_err(Error::MediaStore)?;

        #[cfg(feature = "e2e-encryption")]
        self.crypto_store.close().await.map_err(Error::CryptoStore)?;

        Ok(())
    }

    /// Reopen all stores after a close, re-opening database connections.
    pub async fn reopen_stores(&self) -> Result<()> {
        #[cfg(feature = "e2e-encryption")]
        self.crypto_store.reopen().await.map_err(Error::CryptoStore)?;

        self.media_store.reopen().await.map_err(Error::MediaStore)?;
        self.event_cache_store.reopen().await.map_err(Error::EventCacheStore)?;
        self.state_store.reopen().await?;

        Ok(())
    }
}

/// Represent the `required_state` values sent by a sync request.
///
/// This is useful to track what state events have been requested when handling
/// a response.
///
/// For example, if a sync requests the `m.room.encryption` state event, and the
/// server replies with nothing, if means the room **is not** encrypted. Without
/// knowing which state event was required by the sync, it is impossible to
/// interpret the absence of state event from the server as
/// _the room's encryption state is **not encrypted**_ or
/// _the room's encryption state is **unknown**_.
#[derive(Debug, Default)]
pub struct RequestedRequiredStates {
    default: Vec<(StateEventType, String)>,
    for_rooms: HashMap<OwnedRoomId, Vec<(StateEventType, String)>>,
}

impl RequestedRequiredStates {
    /// Create a new `RequestedRequiredStates`.
    ///
    /// `default` represents the `required_state` value for all rooms.
    /// `for_rooms` is the `required_state` per room.
    pub fn new(
        default: Vec<(StateEventType, String)>,
        for_rooms: HashMap<OwnedRoomId, Vec<(StateEventType, String)>>,
    ) -> Self {
        Self { default, for_rooms }
    }

    /// Get the `required_state` value for a specific room.
    pub fn for_room(&self, room_id: &RoomId) -> &[(StateEventType, String)] {
        self.for_rooms.get(room_id).unwrap_or(&self.default)
    }
}

impl From<&msc4186::Request> for RequestedRequiredStates {
    fn from(request: &msc4186::Request) -> Self {
        // The following information is missing in the MSC4186 at the time of
        // writing (2025-03-12) but: the `required_state`s from all lists and
        // from all room subscriptions are combined by doing an union.
        //
        // Thus, we can do the same here, put the union in `default` and keep
        // `for_rooms` empty. The `Self::for_room` will automatically do the
        // fallback.
        let mut default = BTreeSet::new();

        for list in request.lists.values() {
            default.extend(BTreeSet::from_iter(list.room_details.required_state.iter().cloned()));
        }

        for room_subscription in request.room_subscriptions.values() {
            default.extend(BTreeSet::from_iter(room_subscription.required_state.iter().cloned()));
        }

        Self { default: default.into_iter().collect(), for_rooms: HashMap::new() }
    }
}

/// An enum that defines what the [`BaseClient`] should consider a DM room.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum DmRoomDefinition {
    /// Standard Matrix spec definition: a room linked to a user in an
    /// `m.direct` event.
    #[default]
    MatrixSpec,
    /// A room that is direct, as per the spec but also contains at most 2
    /// active members.
    TwoMembers,
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use futures_util::FutureExt as _;
    use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
    use matrix_sdk_test::{
        InvitedRoomBuilder, LeftRoomBuilder, SyncResponseBuilder, User, async_test,
        event_factory::EventFactory, ruma_response_from_json,
    };
    #[cfg(feature = "unstable-msc4426")]
    use ruma::profile::{
        ProfileFieldValue, StatusProfileField, UserProfileChanges, UserProfileUpdate,
    };
    use ruma::{
        MilliSecondsSinceUnixEpoch, RoomId,
        api::client::{self as api, sync::sync_events::msc4186},
        event_id,
        events::{StateEventType, room::member::MembershipState},
        room_id,
        serde::Raw,
        user_id,
    };
    use serde_json::{json, value::to_raw_value};
    use strass::assert_let;

    use super::{BaseClient, RequestedRequiredStates};
    use crate::{
        DmRoomDefinition, RoomDisplayName, RoomState, SessionMeta,
        client::ThreadingSupport,
        store::{RoomLoadSettings, StateStoreExt, StoreConfig},
        test_utils::logged_in_base_client,
    };
    #[cfg(feature = "unstable-msc4426")]
    use crate::{RoomMemberships, store::StateChanges};

    /// Changed for Dirac: a new `OlmMachine` that waits for a reader of the
    /// old one to finish does not hold up that reader when it reads the
    /// machine again, as a key query does whose answer the machine takes:
    /// each waited for the other for good, and with them everything that
    /// encrypts or decrypts.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_waiting_new_olm_machine_does_not_block_readers() {
        use std::time::Duration;

        use matrix_sdk_common::{executor::spawn, sleep::sleep, timeout::timeout};

        let client = logged_in_base_client(None).await;
        let first_read = client.olm_machine().await;
        let old = first_read.as_ref().unwrap().clone();

        let regenerating = client.clone();
        let regenerate = spawn(async move { regenerating.regenerate_olm(None).await });
        sleep(Duration::from_millis(200)).await;
        assert!(!regenerate.is_finished(), "the new machine did not wait for the first read");

        drop(
            timeout(client.olm_machine(), Duration::from_secs(5))
                .await
                .expect("the second read waits behind the new machine, which waits for the first"),
        );
        drop(first_read);

        timeout(regenerate, Duration::from_secs(5))
            .await
            .expect("the new machine was never put in place")
            .unwrap()
            .unwrap();
        let new = client.olm_machine().await.clone().unwrap();
        assert!(!new.same_as(&old), "the machine was not replaced");
    }

    /// Changed for Dirac: what the old `OlmMachine` writes while the new one
    /// waits for it is known to the new one, which reads the store only once
    /// nobody uses the old one any more.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_new_olm_machine_knows_what_the_old_one_wrote_last() {
        use std::time::Duration;

        use matrix_sdk_common::{executor::spawn, sleep::sleep, timeout::timeout};

        let client = logged_in_base_client(None).await;
        let old = client.olm_machine().await;
        let machine = old.as_ref().unwrap();
        assert!(!machine.cross_signing_status().await.has_master);

        let regenerating = client.clone();
        let regenerate = spawn(async move { regenerating.regenerate_olm(None).await });
        sleep(Duration::from_millis(200)).await;
        assert!(!regenerate.is_finished(), "the new machine did not wait for the old one");

        machine.bootstrap_cross_signing(false).await.unwrap();
        assert!(machine.cross_signing_status().await.is_complete());
        drop(old);

        timeout(regenerate, Duration::from_secs(5))
            .await
            .expect("the new machine was never put in place")
            .unwrap()
            .unwrap();
        let new = client.olm_machine().await;
        assert!(
            new.as_ref().unwrap().cross_signing_status().await.is_complete(),
            "the new machine misses the keys the old one kept"
        );
    }

    #[test]
    fn test_requested_required_states() {
        let room_id_0 = room_id!("!r0");
        let room_id_1 = room_id!("!r1");

        let requested_required_states = RequestedRequiredStates::new(
            vec![(StateEventType::RoomAvatar, "".to_owned())],
            HashMap::from([(
                room_id_0.to_owned(),
                vec![
                    (StateEventType::RoomMember, "foo".to_owned()),
                    (StateEventType::RoomEncryption, "".to_owned()),
                ],
            )]),
        );

        // A special set of state events exists for `room_id_0`.
        assert_eq!(
            requested_required_states.for_room(room_id_0),
            &[
                (StateEventType::RoomMember, "foo".to_owned()),
                (StateEventType::RoomEncryption, "".to_owned()),
            ]
        );

        // No special list for `room_id_1`, it should return the defaults.
        assert_eq!(
            requested_required_states.for_room(room_id_1),
            &[(StateEventType::RoomAvatar, "".to_owned()),]
        );
    }

    #[test]
    fn test_requested_required_states_from_sync_v5_request() {
        let room_id_0 = room_id!("!r0");
        let room_id_1 = room_id!("!r1");

        // Empty request.
        let mut request = msc4186::Request::new();

        {
            let requested_required_states = RequestedRequiredStates::from(&request);

            assert!(requested_required_states.default.is_empty());
            assert!(requested_required_states.for_rooms.is_empty());
        }

        // One list.
        request.lists.insert("foo".to_owned(), {
            let mut list = msc4186::request::List::default();
            list.room_details.required_state = vec![
                (StateEventType::RoomAvatar, "".to_owned()),
                (StateEventType::RoomEncryption, "".to_owned()),
            ];

            list
        });

        {
            let requested_required_states = RequestedRequiredStates::from(&request);

            assert_eq!(
                requested_required_states.default,
                &[
                    (StateEventType::RoomAvatar, "".to_owned()),
                    (StateEventType::RoomEncryption, "".to_owned())
                ]
            );
            assert!(requested_required_states.for_rooms.is_empty());
        }

        // Two lists.
        request.lists.insert("bar".to_owned(), {
            let mut list = msc4186::request::List::default();
            list.room_details.required_state = vec![
                (StateEventType::RoomEncryption, "".to_owned()),
                (StateEventType::RoomName, "".to_owned()),
            ];

            list
        });

        {
            let requested_required_states = RequestedRequiredStates::from(&request);

            // Union of the state events.
            assert_eq!(
                requested_required_states.default,
                &[
                    (StateEventType::RoomAvatar, "".to_owned()),
                    (StateEventType::RoomEncryption, "".to_owned()),
                    (StateEventType::RoomName, "".to_owned()),
                ]
            );
            assert!(requested_required_states.for_rooms.is_empty());
        }

        // One room subscription.
        request.room_subscriptions.insert(room_id_0.to_owned(), {
            let mut room_subscription = msc4186::request::RoomSubscription::default();

            room_subscription.required_state = vec![
                (StateEventType::RoomJoinRules, "".to_owned()),
                (StateEventType::RoomEncryption, "".to_owned()),
            ];

            room_subscription
        });

        {
            let requested_required_states = RequestedRequiredStates::from(&request);

            // Union of state events, all in `default`, still nothing in
            // `for_rooms`.
            assert_eq!(
                requested_required_states.default,
                &[
                    (StateEventType::RoomAvatar, "".to_owned()),
                    (StateEventType::RoomEncryption, "".to_owned()),
                    (StateEventType::RoomJoinRules, "".to_owned()),
                    (StateEventType::RoomName, "".to_owned()),
                ]
            );
            assert!(requested_required_states.for_rooms.is_empty());
        }

        // Two room subscriptions.
        request.room_subscriptions.insert(room_id_1.to_owned(), {
            let mut room_subscription = msc4186::request::RoomSubscription::default();

            room_subscription.required_state = vec![
                (StateEventType::RoomName, "".to_owned()),
                (StateEventType::RoomTopic, "".to_owned()),
            ];

            room_subscription
        });

        {
            let requested_required_states = RequestedRequiredStates::from(&request);

            // Union of state events, all in `default`, still nothing in
            // `for_rooms`.
            assert_eq!(
                requested_required_states.default,
                &[
                    (StateEventType::RoomAvatar, "".to_owned()),
                    (StateEventType::RoomEncryption, "".to_owned()),
                    (StateEventType::RoomJoinRules, "".to_owned()),
                    (StateEventType::RoomName, "".to_owned()),
                    (StateEventType::RoomTopic, "".to_owned()),
                ]
            );
        }
    }

    #[async_test]
    async fn test_invite_after_leaving() {
        let user_id = user_id!("@alice:example.org");
        let room_id = room_id!("!test:example.org");

        let client = logged_in_base_client(Some(user_id)).await;
        let f = EventFactory::new();

        let mut sync_builder = SyncResponseBuilder::new();

        let response = sync_builder
            .add_left_room(
                LeftRoomBuilder::new(room_id).add_timeline_event(
                    EventFactory::new()
                        .member(user_id)
                        .membership(MembershipState::Leave)
                        .display_name("Alice")
                        .event_id(event_id!("$994173582443PhrSn:example.org")),
                ),
            )
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Left);

        let response = sync_builder
            .add_invited_room(
                InvitedRoomBuilder::new(room_id).add_state_event(
                    f.member(user_id)
                        .sender(user_id!("@example:example.org"))
                        .membership(MembershipState::Invite)
                        .display_name("Alice"),
                ),
            )
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Invited);
    }

    #[async_test]
    async fn test_invite_displayname() {
        let user_id = user_id!("@alice:example.org");
        let room_id = room_id!("!ithpyNKDtmhneaTQja:example.org");

        let client = logged_in_base_client(Some(user_id)).await;

        let response = ruma_response_from_json(&json!({
            "next_batch": "asdkl;fjasdkl;fj;asdkl;f",
            "device_one_time_keys_count": {
                "signed_curve25519": 50u64
            },
            "device_unused_fallback_key_types": [
                "signed_curve25519"
            ],
            "rooms": {
                "invite": {
                    "!ithpyNKDtmhneaTQja:example.org": {
                        "invite_state": {
                            "events": [
                                {
                                    "content": {
                                        "creator": "@test:example.org",
                                        "room_version": "9"
                                    },
                                    "sender": "@test:example.org",
                                    "state_key": "",
                                    "type": "m.room.create"
                                },
                                {
                                    "content": {
                                        "join_rule": "invite"
                                    },
                                    "sender": "@test:example.org",
                                    "state_key": "",
                                    "type": "m.room.join_rules"
                                },
                                {
                                    "content": {
                                        "algorithm": "m.megolm.v1.aes-sha2"
                                    },
                                    "sender": "@test:example.org",
                                    "state_key": "",
                                    "type": "m.room.encryption"
                                },
                                {
                                    "content": {
                                        "avatar_url": "mxc://example.org/dcBBDwuWEUrjfrOchvkirUST",
                                        "displayname": "Kyra",
                                        "membership": "join"
                                    },
                                    "sender": "@test:example.org",
                                    "state_key": "@test:example.org",
                                    "type": "m.room.member"
                                },
                                {
                                    "content": {
                                        "avatar_url": "mxc://example.org/ABFEXSDrESxovWwEnCYdNcHT",
                                        "displayname": "alice",
                                        "is_direct": true,
                                        "membership": "invite"
                                    },
                                    "origin_server_ts": 1650878657984u64,
                                    "sender": "@test:example.org",
                                    "state_key": "@alice:example.org",
                                    "type": "m.room.member",
                                    "unsigned": {
                                        "age": 14u64
                                    },
                                    "event_id": "$fLDqltg9Puj-kWItLSFVHPGN4YkgpYQf2qImPzdmgrE"
                                }
                            ]
                        }
                    }
                }
            }
        }));

        client.receive_sync_response(response).await.unwrap();

        let room = client.get_room(room_id).expect("Room not found");
        assert_eq!(room.state(), RoomState::Invited);
        assert_eq!(
            room.compute_display_name().await.expect("fetching display name failed").into_inner(),
            RoomDisplayName::Calculated("Kyra".to_owned())
        );
    }

    #[async_test]
    async fn test_deserialization_failure() {
        let user_id = user_id!("@alice:example.org");
        let room_id = room_id!("!ithpyNKDtmhneaTQja:example.org");

        let client = BaseClient::new(
            StoreConfig::new(CrossProcessLockConfig::SingleProcess),
            ThreadingSupport::Disabled,
            DmRoomDefinition::default(),
        );
        client
            .activate(
                SessionMeta { user_id: user_id.to_owned(), device_id: "FOOBAR".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .unwrap();

        let response = ruma_response_from_json(&json!({
            "next_batch": "asdkl;fjasdkl;fj;asdkl;f",
            "rooms": {
                "join": {
                    "!ithpyNKDtmhneaTQja:example.org": {
                        "state": {
                            "events": [
                                {
                                    "invalid": "invalid",
                                },
                                {
                                    "content": {
                                        "name": "The room name"
                                    },
                                    "event_id": "$143273582443PhrSn:example.org",
                                    "origin_server_ts": 1432735824653u64,
                                    "room_id": "!jEsUZKDJdhlrceRyVU:example.org",
                                    "sender": "@example:example.org",
                                    "state_key": "",
                                    "type": "m.room.name",
                                    "unsigned": {
                                        "age": 1234
                                    }
                                },
                            ]
                        }
                    }
                }
            }
        }));

        client.receive_sync_response(response).await.unwrap();
        client
            .state_store()
            .get_state_event_static::<ruma::events::room::name::RoomNameEventContent>(room_id)
            .await
            .expect("Failed to fetch state event")
            .expect("State event not found")
            .deserialize()
            .expect("Failed to deserialize state event");
    }

    #[async_test]
    async fn test_invited_members_arent_ignored() {
        let user_id = user_id!("@alice:example.org");
        let inviter_user_id = user_id!("@bob:example.org");
        let room_id = room_id!("!ithpyNKDtmhneaTQja:example.org");

        let client = BaseClient::new(
            StoreConfig::new(CrossProcessLockConfig::SingleProcess),
            ThreadingSupport::Disabled,
            DmRoomDefinition::default(),
        );
        client
            .activate(
                SessionMeta { user_id: user_id.to_owned(), device_id: "FOOBAR".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .unwrap();

        // Preamble: let the SDK know about the room.
        let mut sync_builder = SyncResponseBuilder::new();
        let response = sync_builder
            .add_joined_room(matrix_sdk_test::JoinedRoomBuilder::new(room_id))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        // When I process the result of a /members request that only contains an
        // invited member,
        let request = api::membership::get_member_events::v3::Request::new(room_id.to_owned());

        let raw_member_event = json!({
            "content": {
                "avatar_url": "mxc://localhost/fewjilfewjil42",
                "displayname": "Invited Alice",
                "membership": "invite"
            },
            "event_id": "$151800140517rfvjc:localhost",
            "origin_server_ts": 151800140,
            "room_id": room_id,
            "sender": inviter_user_id,
            "state_key": user_id,
            "type": "m.room.member",
            "unsigned": {
                "age": 13374242,
            }
        });
        let response = api::membership::get_member_events::v3::Response::new(vec![Raw::from_json(
            to_raw_value(&raw_member_event).unwrap(),
        )]);

        // It's correctly processed,
        client.receive_all_members(room_id, &request, &response).await.unwrap();

        let room = client.get_room(room_id).unwrap();

        // And I can get the invited member display name and avatar.
        let member = room.get_member(user_id).await.expect("ok").expect("exists");

        assert_eq!(member.user_id(), user_id);
        assert_eq!(member.display_name().unwrap(), "Invited Alice");
        assert_eq!(member.avatar_url().unwrap().to_string(), "mxc://localhost/fewjilfewjil42");
    }

    #[async_test]
    async fn test_reinvited_members_get_a_display_name() {
        let user_id = user_id!("@alice:example.org");
        let inviter_user_id = user_id!("@bob:example.org");
        let room_id = room_id!("!ithpyNKDtmhneaTQja:example.org");

        let client = BaseClient::new(
            StoreConfig::new(CrossProcessLockConfig::SingleProcess),
            ThreadingSupport::Disabled,
            DmRoomDefinition::default(),
        );
        client
            .activate(
                SessionMeta { user_id: user_id.to_owned(), device_id: "FOOBAR".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .unwrap();

        // Preamble: let the SDK know about the room, and that the invited user
        // left it.
        let f = EventFactory::new().sender(user_id);
        let mut sync_builder = SyncResponseBuilder::new();
        let response = sync_builder
            .add_joined_room(
                matrix_sdk_test::JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.member(user_id).leave()),
            )
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        // Now, say that the user has been re-invited.
        let request = api::membership::get_member_events::v3::Request::new(room_id.to_owned());

        let raw_member_event = json!({
            "content": {
                "avatar_url": "mxc://localhost/fewjilfewjil42",
                "displayname": "Invited Alice",
                "membership": "invite"
            },
            "event_id": "$151800140517rfvjc:localhost",
            "origin_server_ts": 151800140,
            "room_id": room_id,
            "sender": inviter_user_id,
            "state_key": user_id,
            "type": "m.room.member",
            "unsigned": {
                "age": 13374242,
            }
        });
        let response = api::membership::get_member_events::v3::Response::new(vec![Raw::from_json(
            to_raw_value(&raw_member_event).unwrap(),
        )]);

        // It's correctly processed,
        client.receive_all_members(room_id, &request, &response).await.unwrap();

        let room = client.get_room(room_id).unwrap();

        // And I can get the invited member display name and avatar.
        let member = room.get_member(user_id).await.expect("ok").expect("exists");

        assert_eq!(member.user_id(), user_id);
        assert_eq!(member.display_name().unwrap(), "Invited Alice");
        assert_eq!(member.avatar_url().unwrap().to_string(), "mxc://localhost/fewjilfewjil42");
    }

    async fn base_client_with_joined_room(room_id: &RoomId) -> BaseClient {
        let client = logged_in_base_client(Some(user_id!("@alice:example.org"))).await;

        let mut sync_builder = SyncResponseBuilder::new();
        let response = sync_builder
            .add_joined_room(matrix_sdk_test::JoinedRoomBuilder::new(room_id))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        client
    }

    #[async_test]
    async fn test_inactive_members_do_not_make_a_display_name_ambiguous() {
        let joined_user_id = user_id!("@bob:example.org");
        let left_user_id = user_id!("@carol:example.org");
        let room_id = room_id!("!ithpyNKDtmhneaTQja:example.org");

        let client = base_client_with_joined_room(room_id).await;

        // A joined member and a member who left share a display name.
        let f = EventFactory::new().room(room_id);
        let request = api::membership::get_member_events::v3::Request::new(room_id.to_owned());
        let response = api::membership::get_member_events::v3::Response::new(vec![
            f.member(joined_user_id).display_name("Amandine").into_raw(),
            f.member(left_user_id)
                .display_name("Amandine")
                .membership(MembershipState::Leave)
                .into_raw(),
        ]);

        client.receive_all_members(room_id, &request, &response).await.unwrap();

        let room = client.get_room(room_id).unwrap();
        let member = room.get_member(joined_user_id).await.expect("ok").expect("exists");

        assert_eq!(member.display_name().unwrap(), "Amandine");
        assert!(!member.name_ambiguous());
    }

    #[async_test]
    async fn test_active_members_make_a_display_name_ambiguous() {
        let joined_user_id = user_id!("@bob:example.org");
        let invited_user_id = user_id!("@carol:example.org");
        let room_id = room_id!("!ithpyNKDtmhneaTQja:example.org");

        let client = base_client_with_joined_room(room_id).await;

        // A joined member and an invited member share a display name.
        let f = EventFactory::new().room(room_id);
        let request = api::membership::get_member_events::v3::Request::new(room_id.to_owned());
        let response = api::membership::get_member_events::v3::Response::new(vec![
            f.member(joined_user_id).display_name("Amandine").into_raw(),
            f.member(invited_user_id)
                .display_name("Amandine")
                .membership(MembershipState::Invite)
                .into_raw(),
        ]);

        client.receive_all_members(room_id, &request, &response).await.unwrap();

        // Then both display names are ambiguous.
        let room = client.get_room(room_id).unwrap();

        let joined = room.get_member(joined_user_id).await.expect("ok").expect("exists");
        assert!(joined.name_ambiguous());

        let invited = room.get_member(invited_user_id).await.expect("ok").expect("exists");
        assert!(invited.name_ambiguous());
    }

    #[cfg(feature = "unstable-msc4426")]
    #[async_test]
    async fn test_room_member_carries_global_profile_status() {
        let user_id = user_id!("@alice:example.org");
        let room_id = room_id!("!ithpyNKDtmhneaTQja:example.org");

        let client = BaseClient::new(
            StoreConfig::new(CrossProcessLockConfig::SingleProcess),
            ThreadingSupport::Disabled,
            DmRoomDefinition::default(),
        );
        client
            .activate(
                SessionMeta { user_id: user_id.to_owned(), device_id: "FOOBAR".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .unwrap();

        // Let the SDK know about the room, with the user as a joined member.
        let f = EventFactory::new().sender(user_id);
        let mut sync_builder = SyncResponseBuilder::new();
        let response = sync_builder
            .add_joined_room(
                matrix_sdk_test::JoinedRoomBuilder::new(room_id).add_state_event(f.member(user_id)),
            )
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        let room = client.get_room(room_id).unwrap();

        // Without a global profile, the member has no status.
        let member = room.get_member(user_id).await.expect("ok").expect("exists");
        assert!(member.status().is_none());

        // Save a global profile carrying an `m.status` for the member.
        let mut changes = StateChanges::default();
        changes.global_profiles.insert(user_id.to_owned(), {
            let mut profile_changes = UserProfileChanges::new();
            profile_changes.insert_updated_value(ProfileFieldValue::Status(
                StatusProfileField::new("Working".to_owned(), "💻".to_owned()),
            ));
            UserProfileUpdate::Updated(profile_changes)
        });
        client.state_store().save_changes(&changes).await.unwrap();

        // `get_member` surfaces the status from the global profile.
        let member = room.get_member(user_id).await.expect("ok").expect("exists");
        let status = member.status().expect("status is set");
        assert_eq!(status.text, "Working");
        assert_eq!(status.emoji, "💻");

        // `members` surfaces it too.
        let members = room.members(RoomMemberships::JOIN).await.unwrap();
        let member =
            members.iter().find(|m| m.user_id() == user_id).expect("member is in the list");
        let status = member.status().expect("status is set");
        assert_eq!(status.text, "Working");
        assert_eq!(status.emoji, "💻");
    }

    #[async_test]
    async fn test_ignored_user_list_changes() {
        let user_id = user_id!("@alice:example.org");
        let client = BaseClient::new(
            StoreConfig::new(CrossProcessLockConfig::SingleProcess),
            ThreadingSupport::Disabled,
            DmRoomDefinition::default(),
        );

        client
            .activate(
                SessionMeta { user_id: user_id.to_owned(), device_id: "FOOBAR".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .unwrap();

        let mut subscriber = client.subscribe_to_ignore_user_list_changes();
        assert!(subscriber.next().now_or_never().is_none());

        let f = EventFactory::new();
        let mut sync_builder = SyncResponseBuilder::new();
        let response = sync_builder
            .add_global_account_data(f.ignored_user_list([User::Bob.into()]))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        assert_let!(Some(ignored) = subscriber.next().await);
        assert_eq!(ignored, [User::Bob]);

        // Receive the same response.
        let response = sync_builder
            .add_global_account_data(f.ignored_user_list([User::Bob.into()]))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        // No changes in the ignored list.
        assert!(subscriber.next().now_or_never().is_none());

        // Now remove Bob from the ignored list.
        let response =
            sync_builder.add_global_account_data(f.ignored_user_list([])).build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        assert_let!(Some(ignored) = subscriber.next().await);
        assert!(ignored.is_empty());
    }

    async fn store_with_ignored_user() -> StoreConfig {
        let store = StoreConfig::new(CrossProcessLockConfig::SingleProcess);
        let user_id = user_id!("@alice:example.org");

        let client =
            BaseClient::new(store.clone(), ThreadingSupport::Disabled, DmRoomDefinition::default());

        client
            .activate(
                SessionMeta { user_id: user_id.to_owned(), device_id: "FOOBAR".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .unwrap();

        // Ignore a user.
        let event_factory = EventFactory::new();
        let response = SyncResponseBuilder::new()
            .add_global_account_data(event_factory.ignored_user_list([User::Bob.into()]))
            .build_sync_response();

        client.receive_sync_response(response).await.unwrap();

        store
    }

    #[async_test]
    async fn test_ignored_user_list_restored_on_activation() {
        let store = store_with_ignored_user().await;
        let user_id = user_id!("@alice:example.org");

        // New client with the previously populated store.
        let client =
            BaseClient::new(store, ThreadingSupport::Disabled, DmRoomDefinition::default());

        // Acrivation should hydrate the ignored user list.
        client
            .activate(
                SessionMeta { user_id: user_id.to_owned(), device_id: "FOOBAR".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .unwrap();

        let mut subscriber = client.subscribe_to_ignore_user_list_changes();

        // The ignored user list is restored from the store.
        assert_eq!(subscriber.get(), [User::Bob]);

        // No changes occurred after subscribing.
        assert!(subscriber.next().now_or_never().is_none());
    }

    #[async_test]
    async fn test_is_user_ignored() {
        let ignored_user_id = user_id!("@alice:example.org");
        let client = logged_in_base_client(None).await;

        let mut sync_builder = SyncResponseBuilder::new();
        let f = EventFactory::new();
        let response = sync_builder
            .add_global_account_data(f.ignored_user_list([ignored_user_id.to_owned()]))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        assert!(client.is_user_ignored(ignored_user_id).await);
    }

    // Changed for Dirac: a sync that marked the room joined before the join
    // completed here, at whatever point, leaves the accepted invite
    // remembered all the same.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_join_remembers_the_invite_after_a_sync_marked_the_room_joined() {
        let user_id = user_id!("@alice:localhost");
        let inviter = user_id!("@ingrid:localhost");
        let room_id = room_id!("!raced:localhost");
        let client = logged_in_base_client(Some(user_id)).await;
        let f = EventFactory::new().room(room_id);

        let mut sync_builder = SyncResponseBuilder::new();
        let response = sync_builder
            .add_invited_room(InvitedRoomBuilder::new(room_id).add_state_event(
                f.member(user_id).sender(inviter).membership(MembershipState::Invite),
            ))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();
        sync_builder.clear();
        let response = sync_builder
            .add_joined_room(matrix_sdk_test::JoinedRoomBuilder::new(room_id).add_state_event(
                f.member(user_id).sender(user_id).membership(MembershipState::Join),
            ))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Joined);

        client
            .room_joined_accepting_invite(room_id, inviter, MilliSecondsSinceUnixEpoch::now())
            .await
            .unwrap();
        assert_let!(
            Ok(Some(details)) = client.get_pending_key_bundle_details_for_room(room_id).await
        );
        assert_eq!(details.inviter, inviter);
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_invite_details_are_set() {
        let user_id = user_id!("@alice:localhost");
        let client = logged_in_base_client(Some(user_id)).await;
        let known_room_id = room_id!("!invited:localhost");
        let unknown_room_id = room_id!("!unknown:localhost");

        let mut sync_builder = SyncResponseBuilder::new();
        let response = sync_builder
            .add_invited_room(InvitedRoomBuilder::new(known_room_id))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        // Let us first check the initial state, we should have a room in the
        // invite state.
        let invited_room = client
            .get_room(known_room_id)
            .expect("The sync should have created a room in the invited state");

        assert_eq!(invited_room.state(), RoomState::Invited);
        assert!(
            client.get_pending_key_bundle_details_for_room(known_room_id).await.unwrap().is_none()
        );

        // Now we join the room.
        let joined_room = client
            .room_joined(known_room_id, Some(user_id.to_owned()))
            .await
            .expect("We should be able to mark a room as joined");

        // Yup, we now have some invite details.
        assert_eq!(joined_room.state(), RoomState::Joined);
        assert_let!(
            Ok(Some(details)) = client.get_pending_key_bundle_details_for_room(known_room_id).await
        );
        assert_eq!(details.inviter, user_id);

        // If we didn't know about the room before the join, we assume that
        // there wasn't an invite and we don't record the timestamp.
        assert!(client.get_room(unknown_room_id).is_none());
        let unknown_room = client
            .room_joined(unknown_room_id, Some(user_id.to_owned()))
            .await
            .expect("We should be able to mark a room as joined");

        assert_eq!(unknown_room.state(), RoomState::Joined);
        assert!(
            client
                .get_pending_key_bundle_details_for_room(unknown_room_id)
                .await
                .unwrap()
                .is_none()
        );

        sync_builder.clear();
        let response =
            sync_builder.add_left_room(LeftRoomBuilder::new(known_room_id)).build_sync_response();
        client.receive_sync_response(response).await.unwrap();

        // Now that we left the room, we shouldn't have any details anymore.
        let left_room = client
            .get_room(known_room_id)
            .expect("The sync should have created a room in the invited state");

        assert_eq!(left_room.state(), RoomState::Left);
        assert!(
            client.get_pending_key_bundle_details_for_room(known_room_id).await.unwrap().is_none()
        );
    }

    /// Changed for Dirac: a save that copied a room's info before its
    /// members were marked missing outside the state store's lock (an
    /// invite sent, a new subscription) does not lose that mark, in memory
    /// or in the store: the list would be believed complete without the
    /// change that marked it.
    #[async_test]
    async fn test_a_save_of_an_older_copy_of_a_room_keeps_a_mark_of_its_members() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!marked:localhost");
        let room = client.get_or_create_room(room_id, RoomState::Joined);
        room.mark_members_synced();

        // A sync copies the room's info as it starts...
        let copy = room.clone_info();
        // ...the members are marked missing meanwhile...
        room.mark_members_missing();
        // ...and the sync saves its copy and puts it in place.
        let mut context = crate::response_processors::Context::default();
        context.state_changes.add_room(copy);
        {
            let guard = client.state_store_lock().lock().await;
            crate::response_processors::changes::save_and_apply(
                context,
                &client.state_store,
                &guard,
                &client.ignore_user_list_changes,
                None,
            )
            .await
            .unwrap();
        }

        assert!(!room.are_members_synced(), "the room lost the mark");
        let stored = client
            .state_store()
            .get_room_infos(&RoomLoadSettings::One(room_id.to_owned()))
            .await
            .unwrap();
        assert!(!stored[0].are_members_synced(), "the store lost the mark");

        // A copy put in place directly keeps it too.
        room.mark_members_synced();
        let copy = room.clone_info();
        room.mark_members_missing();
        room.update_room_info(|_| (copy, Default::default())).await;
        assert!(!room.are_members_synced(), "the room lost the second mark");
    }

    /// Changed for Dirac: whatever a room's members were while the account
    /// was not in it, they are asked for again once it is back, also when
    /// only the sync tells of the rejoin.
    #[async_test]
    async fn test_a_rejoin_known_from_a_sync_marks_the_members_missing() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!rejoined:localhost");
        let room = client.get_or_create_room(room_id, RoomState::Joined);
        room.mark_members_synced();

        let mut sync_builder = SyncResponseBuilder::new();
        let response =
            sync_builder.add_left_room(LeftRoomBuilder::new(room_id)).build_sync_response();
        client.receive_sync_response(response).await.unwrap();
        assert_eq!(room.state(), RoomState::Left);

        let response = sync_builder
            .add_joined_room(matrix_sdk_test::JoinedRoomBuilder::new(room_id))
            .build_sync_response();
        client.receive_sync_response(response).await.unwrap();
        assert_eq!(room.state(), RoomState::Joined);

        assert!(!room.are_members_synced(), "the list from before the rejoin is believed");
    }
}
