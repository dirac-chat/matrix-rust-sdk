// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
use std::{future, ops::Deref, sync::Arc};

use futures_core::Stream;
use futures_util::StreamExt;
use matrix_sdk_common::{
    cross_process_lock::{CrossProcessLock, CrossProcessLockConfig},
    executor::spawn,
};
use ruma::{DeviceId, OwnedDeviceId, OwnedRoomId, OwnedUserId, UserId};
use tokio::sync::{Mutex, MutexGuard, broadcast};
use tokio_stream::wrappers::{BroadcastStream, errors::BroadcastStreamRecvError};
use tracing::{debug, trace, warn};

use super::{
    DeviceChanges, IdentityChanges, LockableCryptoStore, caches::SessionStore,
    types::RoomKeyBundleInfo,
};
use crate::{
    CryptoStoreError, OwnUserIdentityData, Session, UserIdentityData,
    olm::InboundGroupSession,
    store,
    store::{
        Changes, DynCryptoStore, IntoCryptoStore, RoomKeyInfo, RoomKeyWithheldInfo,
        types::SecretsInboxItem,
    },
};

/// A wrapper for crypto store implementations that adds update notifiers.
///
/// This is shared between [`StoreInner`] and
/// [`crate::verification::VerificationStore`].
#[derive(Debug)]
pub(crate) struct CryptoStoreWrapper {
    user_id: OwnedUserId,
    device_id: OwnedDeviceId,

    store: Arc<DynCryptoStore>,

    /// A cache for the Olm Sessions.
    sessions: SessionStore,

    /// The sender side of a broadcast stream that is notified whenever we get
    /// an update to an inbound group session.
    room_keys_received_sender: broadcast::Sender<Vec<RoomKeyInfo>>,

    /// The sender side of a broadcast stream that is notified whenever we
    /// receive an `m.room_key.withheld` message.
    room_keys_withheld_received_sender: broadcast::Sender<Vec<RoomKeyWithheldInfo>>,

    /// The sender side of a broadcast channel which sends out secrets we
    /// received as a `m.secret.send` event.
    secrets_broadcaster: broadcast::Sender<SecretsInboxItem>,

    /// The sender side of a broadcast channel which sends out devices and user
    /// identities which got updated or newly created.
    identities_broadcaster:
        broadcast::Sender<(Option<OwnUserIdentityData>, IdentityChanges, DeviceChanges)>,

    /// The sender side of a broadcast channel which sends out information about
    /// historic room key bundles we have received.
    historic_room_key_bundles_broadcaster: broadcast::Sender<RoomKeyBundleInfo>,

    /// Changed for Dirac: see [`CryptoStoreWrapper::lock_secret_requests()`].
    secret_requests: Mutex<()>,

    /// Changed for Dirac: see [`CryptoStoreWrapper::lock_kept_identities()`].
    kept_identities: Mutex<()>,
    /// Changed for Dirac: see [`CryptoStoreWrapper::lock_identity_writes()`].
    identity_writes: Mutex<()>,
    /// Changed for Dirac: how far the identity archive's clock is ahead of
    /// the system's, in milliseconds, see `identities::kept`. Tests move it.
    archive_clock_offset: std::sync::atomic::AtomicU64,
    /// Changed for Dirac: see [`CryptoStoreWrapper::reset_epoch()`].
    reset_epoch: std::sync::atomic::AtomicU64,
    /// Changed for Dirac: how many uploads of new identity keys await their
    /// answer, see [`CryptoStoreWrapper::reset_epoch()`].
    identity_uploads: std::sync::atomic::AtomicU64,
    /// Changed for Dirac: see [`CryptoStoreWrapper::recipients_epoch()`].
    recipients_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Changed for Dirac: see [`CryptoStoreWrapper::own_keys_answers()`].
    own_keys_answers: tokio::sync::watch::Sender<u64>,
}

/// Capacity of the room keys received broadcast channel.
pub const ROOM_KEYS_RECEIVED_CAPACITY: usize = 10;
/// Capacity of the room keys withheld broadcast channel.
pub const ROOM_KEYS_WITHHELD_RECEIVED_CAPACITY: usize = 10;
/// Capacity of the secrets inbox broadcast channel.
pub const SECRETS_BROADCASTER_CAPACITY: usize = 10;
/// Capacity of the identity data broadcast channel.
pub const IDENTITIES_BROADCASTER_CAPACITY: usize = 20;
/// Capacity of the historic room key bundle broadcast channel.
pub const HISTORIC_ROOM_KEY_BUNDLES_BROADCASTER_CAPACITY: usize = 10;

/// Changed for Dirac: leaves out of `updates` the sessions the store did not
/// keep.
fn keep_announced(updates: &mut Vec<RoomKeyInfo>, refused: &[(OwnedRoomId, String)]) {
    if !refused.is_empty() {
        updates.retain(|update| {
            !refused.iter().any(|(room_id, session_id)| {
                *room_id == update.room_id && *session_id == update.session_id
            })
        });
    }
}

impl CryptoStoreWrapper {
    /// Changed for Dirac: a number that moves on, once it is in effect, with
    /// any change of what is known of users' devices and identities: a
    /// device or an identity saved, a user newly tracked, or a user's
    /// devices said to have changed. What a room key was shared for at one
    /// value is looked at again at another.
    pub(crate) fn recipients_epoch(&self) -> u64 {
        self.recipients_epoch.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Changed for Dirac: see [`CryptoStoreWrapper::recipients_epoch()`].
    pub(crate) fn note_recipients_change(&self) {
        self.recipients_epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn new(user_id: &UserId, device_id: &DeviceId, store: impl IntoCryptoStore) -> Self {
        let room_keys_received_sender = broadcast::Sender::new(ROOM_KEYS_RECEIVED_CAPACITY);
        let room_keys_withheld_received_sender =
            broadcast::Sender::new(ROOM_KEYS_WITHHELD_RECEIVED_CAPACITY);
        let secrets_broadcaster = broadcast::Sender::new(SECRETS_BROADCASTER_CAPACITY);
        // The identities broadcaster is responsible for user identities as well
        // as devices, that's why we increase the capacity here.
        let identities_broadcaster = broadcast::Sender::new(IDENTITIES_BROADCASTER_CAPACITY);
        let historic_room_key_bundles_broadcaster =
            broadcast::Sender::new(HISTORIC_ROOM_KEY_BUNDLES_BROADCASTER_CAPACITY);

        Self {
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),
            store: store.into_crypto_store(),
            sessions: SessionStore::new(),
            room_keys_received_sender,
            room_keys_withheld_received_sender,
            secrets_broadcaster,
            identities_broadcaster,
            historic_room_key_bundles_broadcaster,
            secret_requests: Mutex::new(()),
            kept_identities: Mutex::new(()),
            identity_writes: Mutex::new(()),
            archive_clock_offset: Default::default(),
            reset_epoch: Default::default(),
            identity_uploads: Default::default(),
            recipients_epoch: Default::default(),
            own_keys_answers: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Changed for Dirac: how many `/keys/query` answers that served our own
    /// keys were taken in, saved or not: an answer that changes nothing,
    /// one that leaves out our own device or serves keys that are refused,
    /// counts too. Never lags behind: it is a count.
    pub(crate) fn own_keys_answers(&self) -> tokio::sync::watch::Receiver<u64> {
        self.own_keys_answers.subscribe()
    }

    /// Changed for Dirac: see [`CryptoStoreWrapper::own_keys_answers()`].
    pub(crate) fn note_own_keys_answer(&self) {
        self.own_keys_answers.send_modify(|answers| *answers += 1);
    }

    /// Changed for Dirac: held by every writer that saves outgoing secret
    /// requests, which replace any request for the same secret, as the store
    /// keeps one per secret, and while a request is marked as sent, which
    /// checks first that no newer request replaced it: saved in between, a
    /// newer one would be overwritten by the old one.
    pub(crate) async fn lock_secret_requests(&self) -> MutexGuard<'_, ()> {
        self.secret_requests.lock().await
    }

    /// Changed for Dirac: held while the kept cross-signing identities are
    /// read and written, see `identities::kept`. Taken after the private
    /// identity's lock where both are held, and never across a network call.
    pub(crate) async fn lock_kept_identities(&self) -> MutexGuard<'_, ()> {
        self.kept_identities.lock().await
    }

    /// Changed for Dirac: held by every writer that decides on devices and
    /// user identities from what it read of them, and by what replaces our
    /// own identity, from the read to the write: a `/keys/query` answer,
    /// from the reading of the reset epoch to the saving of what it serves,
    /// the start of a reset attempt, the installation of a reset's keys, and
    /// a verification, from the check of the keys it compared to the saving
    /// of its trust and the putting back in use of archived keys. None of
    /// them then decides on what another changed meanwhile. Taken before the
    /// private identity's lock, the secret requests' and the archive's, and
    /// never across a network call.
    pub(crate) async fn lock_identity_writes(&self) -> MutexGuard<'_, ()> {
        self.identity_writes.lock().await
    }

    /// Changed for Dirac: the account's user ID.
    pub(crate) fn user_id(&self) -> &UserId {
        &self.user_id
    }

    /// Changed for Dirac: this device's ID.
    pub(crate) fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// Changed for Dirac: how far the identity archive's clock is ahead of
    /// the system's, in milliseconds.
    pub(crate) fn archive_clock_offset(&self) -> u64 {
        self.archive_clock_offset.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Changed for Dirac: moves the identity archive's clock forward.
    pub(crate) fn advance_archive_clock(&self, by: std::time::Duration) {
        self.archive_clock_offset
            .fetch_add(by.as_millis() as u64, std::sync::atomic::Ordering::SeqCst);
    }

    /// Changed for Dirac: how many times a reset or setup attempt of our own
    /// identity began, or an upload of new identity keys went out or was
    /// answered, since the store was opened, and whether such an upload
    /// awaits its answer now. A `/keys/query` request sent before one of
    /// these, or while an upload awaits its answer, may be answered with
    /// what the homeserver served before the upload: such an answer neither
    /// ends nor establishes the attempt, see `identities::kept`.
    pub(crate) fn reset_epoch(&self) -> (u64, bool) {
        let epoch = self.reset_epoch.load(std::sync::atomic::Ordering::SeqCst);
        let uploading = self.identity_uploads.load(std::sync::atomic::Ordering::SeqCst) > 0;
        (epoch, uploading)
    }

    /// Changed for Dirac: notes that a new reset or setup attempt begins,
    /// before its upload goes out.
    pub(crate) fn begin_reset_epoch(&self) {
        self.reset_epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Changed for Dirac: notes that an upload of new identity keys goes
    /// out, see [`CryptoStoreWrapper::reset_epoch()`].
    pub(crate) fn begin_identity_upload(&self) {
        self.identity_uploads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.begin_reset_epoch();
    }

    /// Changed for Dirac: notes that an upload of new identity keys was
    /// answered, or failed.
    pub(crate) fn end_identity_upload(&self) {
        self.begin_reset_epoch();
        self.identity_uploads.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Save the set of changes to the store.
    ///
    /// Also responsible for sending updates to the broadcast streams such as
    /// `room_keys_received_sender` and `secrets_broadcaster`.
    ///
    /// # Arguments
    ///
    /// - `changes` - The set of changes that should be stored.
    pub async fn save_changes(&self, changes: Changes) -> store::Result<()> {
        // Changed for Dirac: see `Self::recipients_epoch()`.
        let recipients_changed = !changes.devices.is_empty() || !changes.identities.is_empty();
        self.save(changes, recipients_changed).await
    }

    /// Changed for Dirac: [`Self::save_changes`] for what is noted once a room
    /// key's packet went: that a device in `changes` was told that it gets
    /// none changes nothing of who gets the key.
    pub(crate) async fn save_withheld_marks(&self, changes: Changes) -> store::Result<()> {
        self.save(changes, false).await
    }

    /// Changed for Dirac: writes `changes`, with devices or identities in
    /// them, and moves [`Self::recipients_epoch()`] on as soon as the store is
    /// done with them, whatever becomes of the caller: in a task of its own,
    /// as a store may finish the write of a caller that is gone.
    async fn write_recipients(
        &self,
        changes: Changes,
    ) -> store::Result<Vec<(OwnedRoomId, String)>> {
        let (store, epoch) = (self.store.clone(), self.recipients_epoch.clone());
        spawn(async move {
            let written = store.save_changes_refusing(changes).await;
            epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            written
        })
        .await
        .map_err(|error| CryptoStoreError::Backend(format!("{error:?}").into()))?
    }

    async fn save(&self, changes: Changes, recipients_changed: bool) -> store::Result<()> {
        let mut room_key_updates: Vec<_> =
            changes.inbound_group_sessions.iter().map(RoomKeyInfo::from).collect();

        let withheld_session_updates: Vec<_> = changes
            .withheld_session_info
            .iter()
            .flat_map(|(room_id, session_map)| {
                session_map.iter().map(|(session_id, withheld_event)| RoomKeyWithheldInfo {
                    room_id: room_id.to_owned(),
                    session_id: session_id.to_owned(),
                    withheld_event: withheld_event.clone(),
                })
            })
            .collect();

        // If our own identity verified status changes we need to do some checks
        // on other identities. So remember the verification status before
        // processing the changes
        let own_identity_was_verified_before_change = self
            .store
            .get_user_identity(self.user_id.as_ref())
            .await?
            .as_ref()
            .and_then(|i| i.own())
            .is_some_and(|own| own.is_verified());

        let secrets = changes.secrets.to_owned();
        let devices = changes.devices.to_owned();
        let identities = changes.identities.to_owned();
        let room_key_bundle_updates: Vec<_> =
            changes.received_room_key_bundles.iter().map(RoomKeyBundleInfo::from).collect();

        if devices
            .changed
            .iter()
            .any(|d| d.user_id() == self.user_id && d.device_id() == self.device_id)
        {
            // If our own device key changes, we need to clear the session cache
            // because the sessions contain a copy of our device key.
            self.sessions.clear().await;
        } else {
            // Otherwise add the sessions to the cache.
            for session in &changes.sessions {
                self.sessions.add(session.clone()).await;
            }
        }

        // Changed for Dirac: a session the store did not keep is not
        // announced as received.
        let refused = if recipients_changed {
            self.write_recipients(changes).await?
        } else {
            self.store.save_changes_refusing(changes).await?
        };
        keep_announced(&mut room_key_updates, &refused);

        // If we updated our own public identity, log it for debugging purposes
        if tracing::level_enabled!(tracing::Level::DEBUG) {
            for updated_identity in
                identities.new.iter().chain(identities.changed.iter()).filter_map(|id| id.own())
            {
                let master_key = updated_identity.master_key().get_first_key();
                let user_signing_key = updated_identity.user_signing_key().get_first_key();
                let self_signing_key = updated_identity.self_signing_key().get_first_key();

                debug!(
                    ?master_key,
                    ?user_signing_key,
                    ?self_signing_key,
                    previously_verified = updated_identity.was_previously_verified(),
                    verified = updated_identity.is_verified(),
                    "Stored our own identity"
                );
            }
        }

        if !room_key_updates.is_empty() {
            // Ignore the result. It can only fail if there are no listeners.
            let _ = self.room_keys_received_sender.send(room_key_updates);
        }

        if !withheld_session_updates.is_empty() {
            let _ = self.room_keys_withheld_received_sender.send(withheld_session_updates);
        }

        for secret in secrets {
            let _ = self.secrets_broadcaster.send(secret);
        }

        for bundle_info in room_key_bundle_updates {
            let _ = self.historic_room_key_bundles_broadcaster.send(bundle_info);
        }

        if !devices.is_empty() || !identities.is_empty() {
            // Mapping the devices and user identities from the read-only
            // variant to one's that contain side-effects requires our own
            // identity. This is guaranteed to be up-to-date since we just
            // persisted it.
            let maybe_own_identity =
                self.store.get_user_identity(&self.user_id).await?.and_then(|i| i.into_own());

            // If our identity was not verified before the change and is now,
            // that means this could impact the verification chain of other
            // known identities.
            if let Some(own_identity_after) = maybe_own_identity.as_ref() {
                // Only do this if our identity is passing from not verified to
                // verified, the previously_verified can only change in that
                // case.
                let own_identity_is_verified = own_identity_after.is_verified();

                if !own_identity_was_verified_before_change && own_identity_is_verified {
                    debug!(
                        "Own identity is now verified, check all known identities for verification status changes"
                    );
                    // We need to review all the other identities to see if they
                    // are verified now and mark them as such
                    self.check_all_identities_and_update_was_previously_verified_flag_if_needed(
                        own_identity_after,
                    )
                    .await?;
                } else if own_identity_was_verified_before_change != own_identity_is_verified {
                    // Log that the verification state of the identity changed.
                    debug!(
                        own_identity_is_verified,
                        "The verification state of our own identity has changed",
                    );
                }
            }

            let _ = self.identities_broadcaster.send((maybe_own_identity, identities, devices));
        }

        Ok(())
    }

    async fn check_all_identities_and_update_was_previously_verified_flag_if_needed(
        &self,
        own_identity_after: &OwnUserIdentityData,
    ) -> Result<(), CryptoStoreError> {
        let tracked_users = self.store.load_tracked_users().await?;
        let mut updated_identities: Vec<UserIdentityData> = Default::default();
        for tracked_user in tracked_users {
            if let Some(other_identity) = self
                .store
                .get_user_identity(tracked_user.user_id.as_ref())
                .await?
                .as_ref()
                .and_then(|i| i.other())
                // Changed for Dirac: also one whose pin is not yet the identity
                // that is verified.
                && (!other_identity.was_previously_verified()
                    || other_identity.has_pin_violation())
                && own_identity_after.is_identity_signed(other_identity)
            {
                trace!(?tracked_user.user_id, "Marking set verified_latch to true.");
                other_identity.mark_as_previously_verified();
                updated_identities.push(other_identity.clone().into());
            }
        }

        if !updated_identities.is_empty() {
            let identity_changes =
                IdentityChanges { changed: updated_identities, ..Default::default() };
            self.write_recipients(Changes {
                identities: identity_changes.clone(),
                ..Default::default()
            })
            .await?;

            let _ = self.identities_broadcaster.send((
                Some(own_identity_after.clone()),
                identity_changes,
                DeviceChanges::default(),
            ));
        }

        Ok(())
    }

    pub async fn get_sessions(
        &self,
        sender_key: &str,
    ) -> store::Result<Option<Arc<Mutex<Vec<Session>>>>> {
        let sessions = self.sessions.get(sender_key).await;

        let sessions = if sessions.is_none() {
            let mut entries = self.sessions.entries.write().await;

            let sessions = entries.get(sender_key);

            if sessions.is_some() {
                sessions.cloned()
            } else {
                let sessions = self.store.get_sessions(sender_key).await?;
                let sessions = Arc::new(Mutex::new(sessions.unwrap_or_default()));

                entries.insert(sender_key.to_owned(), sessions.clone());

                Some(sessions)
            }
        } else {
            sessions
        };

        Ok(sessions)
    }

    /// Changed for Dirac: loads the Olm sessions with those of `sender_keys`
    /// not loaded yet, all at once (see
    /// `CryptoStore::get_sessions_of_senders()`), so that
    /// [`CryptoStoreWrapper::get_sessions`] then finds each of them loaded.
    pub async fn load_sessions_of_senders(&self, sender_keys: &[&str]) -> store::Result<()> {
        let mut entries = self.sessions.entries.write().await;
        // Each key once: a key named twice would take its sessions on the
        // first and leave an empty list over them on the second.
        let mut missing: Vec<&str> =
            sender_keys.iter().copied().filter(|key| !entries.contains_key(*key)).collect();
        missing.sort_unstable();
        missing.dedup();
        if missing.is_empty() {
            return Ok(());
        }
        let mut loaded = self.store.get_sessions_of_senders(&missing).await?;
        for sender_key in missing {
            let sessions = loaded.remove(sender_key).unwrap_or_default();
            entries.insert(sender_key.to_owned(), Arc::new(Mutex::new(sessions)));
        }
        Ok(())
    }

    /// Save a list of inbound group sessions to the store.
    ///
    /// # Arguments
    ///
    /// - `sessions` - The sessions to be saved.
    /// - `backed_up_to_version` - If the keys should be marked as having been
    ///   backed up, the version of the backup.
    ///
    /// Changed for Dirac: says which sessions the store did not keep (see
    /// `CryptoStore::save_changes_refusing()`); only those it kept are
    /// announced as received.
    pub async fn save_inbound_group_sessions_refusing(
        &self,
        sessions: Vec<InboundGroupSession>,
        backed_up_to_version: Option<&str>,
    ) -> store::Result<Vec<(OwnedRoomId, String)>> {
        let mut room_key_updates: Vec<_> = sessions.iter().map(RoomKeyInfo::from).collect();
        let refused =
            self.store.save_inbound_group_sessions_refusing(sessions, backed_up_to_version).await?;
        keep_announced(&mut room_key_updates, &refused);

        if !room_key_updates.is_empty() {
            // Ignore the result. It can only fail if there are no listeners.
            let _ = self.room_keys_received_sender.send(room_key_updates);
        }
        Ok(refused)
    }

    /// Receive notifications of room keys being received as a [`Stream`].
    ///
    /// Each time a room key is updated in any way, an update will be sent to
    /// the stream. Updates that happen at the same time are batched into a
    /// [`Vec`].
    ///
    /// If the reader of the stream lags too far behind an error will be sent to
    /// the reader.
    pub fn room_keys_received_stream(
        &self,
    ) -> impl Stream<Item = Result<Vec<RoomKeyInfo>, BroadcastStreamRecvError>> + use<> {
        BroadcastStream::new(self.room_keys_received_sender.subscribe())
    }

    /// Receive notifications of received `m.room_key.withheld` messages.
    ///
    /// Each time an `m.room_key.withheld` is received and stored, an update
    /// will be sent to the stream. Updates that happen at the same time are
    /// batched into a [`Vec`].
    ///
    /// If the reader of the stream lags too far behind, a warning will be
    /// logged and items will be dropped.
    pub fn room_keys_withheld_received_stream(
        &self,
    ) -> impl Stream<Item = Vec<RoomKeyWithheldInfo>> + use<> {
        let stream = BroadcastStream::new(self.room_keys_withheld_received_sender.subscribe());
        Self::filter_errors_out_of_stream(stream, "room_keys_withheld_received_stream")
    }

    /// Receive notifications of gossipped secrets being received and stored in
    /// the secret inbox as a [`Stream`].
    pub fn secrets_stream(&self) -> impl Stream<Item = SecretsInboxItem> + use<> {
        let stream = BroadcastStream::new(self.secrets_broadcaster.subscribe());
        Self::filter_errors_out_of_stream(stream, "secrets_stream")
    }

    /// Receive notifications of historic room key bundles being received and
    /// stored in the store as a [`Stream`].
    pub fn historic_room_key_stream(&self) -> impl Stream<Item = RoomKeyBundleInfo> + use<> {
        let stream = BroadcastStream::new(self.historic_room_key_bundles_broadcaster.subscribe());
        Self::filter_errors_out_of_stream(stream, "bundle_stream")
    }

    /// Returns a stream of newly created or updated cryptographic identities.
    ///
    /// This is just a helper method which allows us to build higher level
    /// device and user identity streams.
    pub(super) fn identities_stream(
        &self,
    ) -> impl Stream<Item = (Option<OwnUserIdentityData>, IdentityChanges, DeviceChanges)> + use<>
    {
        let stream = BroadcastStream::new(self.identities_broadcaster.subscribe());
        // Changed for Dirac: a reader that fell behind gets an update with
        // nothing in it in place of what it missed, which tells it to read
        // again what it follows: a missed deletion of a device is not lost.
        stream.map(|result| match result {
            Ok(update) => update,
            Err(BroadcastStreamRecvError::Lagged(lag)) => {
                warn!("identities_stream missed {lag} updates");
                Default::default()
            }
        })
    }

    /// Helper for *_stream functions: filters errors out of the stream,
    /// creating a new Stream.
    ///
    /// `BroadcastStream`s gives us `Result`s which can fail with
    /// `BroadcastStreamRecvError` if the reader falls behind. That's annoying
    /// to work with, so here we just emit a warning and drop the errors.
    fn filter_errors_out_of_stream<ItemType>(
        stream: BroadcastStream<ItemType>,
        stream_name: &str,
    ) -> impl Stream<Item = ItemType> + use<ItemType>
    where
        ItemType: 'static + Clone + Send,
    {
        let stream_name = stream_name.to_owned();
        stream.filter_map(move |result| {
            future::ready(match result {
                Ok(r) => Some(r),
                Err(BroadcastStreamRecvError::Lagged(lag)) => {
                    warn!("{stream_name} missed {lag} updates");
                    None
                }
            })
        })
    }

    /// Creates a [`CrossProcessLock`] for this store, that will contain the
    /// given key and value when hold.
    pub(crate) fn create_store_lock(
        &self,
        lock_key: String,
        config: CrossProcessLockConfig,
    ) -> CrossProcessLock<LockableCryptoStore> {
        CrossProcessLock::new(LockableCryptoStore(self.store.clone()), lock_key, config)
    }
}

impl Deref for CryptoStoreWrapper {
    type Target = DynCryptoStore;

    fn deref(&self) -> &Self::Target {
        self.store.deref()
    }
}

#[cfg(test)]
mod test {
    use std::{sync::atomic::Ordering, time::Duration};

    use matrix_sdk_test::async_test;
    use ruma::user_id;

    use super::*;
    use crate::{
        machine::test_helpers::get_machine_pair_with_setup_sessions_test_helper,
        store::MemoryStore, verification::failing_store::FailingStore,
    };

    /// Changed for Dirac: a reader of the identities stream that fell
    /// behind is told so with an update that holds nothing.
    #[async_test]
    async fn test_a_lagging_identities_reader_gets_an_empty_update() {
        let user_id = user_id!("@alice:example.com");
        let (first, _) =
            get_machine_pair_with_setup_sessions_test_helper(user_id, user_id, false).await;
        let wrapper = &first.store().inner.store;
        let mut stream = std::pin::pin!(wrapper.identities_stream());
        let device = first.get_device(user_id, first.device_id(), None).await.unwrap().unwrap().inner;
        // The channel rounds its capacity up to a power of two.
        for _ in 0..IDENTITIES_BROADCASTER_CAPACITY.next_power_of_two() + 5 {
            let _ = wrapper.identities_broadcaster.send((
                None,
                IdentityChanges::default(),
                DeviceChanges { changed: vec![device.clone()], ..Default::default() },
            ));
        }
        let (own, identities, devices) = stream.next().await.expect("an update");
        assert!(own.is_none() && identities.new.is_empty() && identities.changed.is_empty());
        assert!(devices.new.is_empty() && devices.changed.is_empty() && devices.deleted.is_empty());
    }

    /// Changed for Dirac: a change of devices that the store has taken in moves
    /// the epoch on, also when something after it fails, or its caller is
    /// gone before the store is done.
    #[async_test]
    async fn test_a_saved_device_change_always_moves_the_epoch_on() {
        let user_id = user_id!("@alice:example.com");
        let (alice, _) =
            get_machine_pair_with_setup_sessions_test_helper(user_id, user_id, false).await;
        let device = alice.get_device(user_id, alice.device_id(), None).await.unwrap().unwrap();
        let (store, _) = FailingStore::new(Arc::new(MemoryStore::new()));
        let (fail_reads, slow) = (store.fail_reads_after_write.clone(), store.slow_write.clone());
        let wrapper =
            Arc::new(CryptoStoreWrapper::new(user_id, "OTHER".into(), store.into_crypto_store()));
        let changes = |devices| Changes { devices, ..Default::default() };
        let new = DeviceChanges { new: vec![device.inner.clone()], ..Default::default() };
        wrapper.save_changes(changes(new.clone())).await.unwrap();

        let epoch = wrapper.recipients_epoch();
        fail_reads.store(true, Ordering::SeqCst);
        let deleted = DeviceChanges { deleted: vec![device.inner.clone()], ..Default::default() };
        wrapper.save_changes(changes(deleted)).await.expect_err("the read after it fails");
        let stored = async || wrapper.get_device(user_id, alice.device_id()).await.unwrap();
        assert!(stored().await.is_none(), "the device is gone");
        assert!(wrapper.recipients_epoch() > epoch, "after a failed read");

        let epoch = wrapper.recipients_epoch();
        slow.store(true, Ordering::SeqCst);
        let saving = spawn({
            let (wrapper, changes) = (wrapper.clone(), changes(new));
            async move { wrapper.save_changes(changes).await }
        });
        while slow.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        saving.abort();
        assert!(saving.await.unwrap_err().is_cancelled());
        while stored().await.is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(wrapper.recipients_epoch() > epoch, "without its caller");
    }

    #[async_test]
    async fn test_cache_cleared_after_device_update() {
        let user_id = user_id!("@alice:example.com");
        let (first, second) =
            get_machine_pair_with_setup_sessions_test_helper(user_id, user_id, false).await;

        let sender_key = second.identity_keys().curve25519.to_base64();

        first
            .store()
            .inner
            .store
            .sessions
            .get(&sender_key)
            .await
            .expect("We should have a session in the cache.");

        let device_data = first
            .get_device(user_id, first.device_id(), None)
            .await
            .unwrap()
            .expect("We should have access to our own device.")
            .inner;

        // When we save a new version of our device keys
        first
            .store()
            .save_changes(Changes {
                devices: DeviceChanges { changed: vec![device_data], ..Default::default() },
                ..Default::default()
            })
            .await
            .unwrap();

        // Then the session is no longer in the cache
        assert!(
            first.store().inner.store.sessions.get(&sender_key).await.is_none(),
            "The session should no longer be in the cache after our own device keys changed"
        );
    }
}
