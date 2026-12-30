// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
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

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};

use futures_core::Stream;
use futures_util::stream;
use matrix_sdk_common::locks::RwLock as StdRwLock;
use ruma::{
    DeviceId, EventId, MilliSecondsSinceUnixEpoch, OwnedDeviceId, OwnedUserId, RoomId,
    SecondsSinceUnixEpoch, TransactionId, UInt, UserId,
    events::{
        AnyMessageLikeEvent, AnyToDeviceEvent, AnyToDeviceEventContent, ToDeviceEvent,
        key::verification::{VerificationMethod, cancel::CancelCode},
    },
    serde::Raw,
    time::Instant,
    uint,
};
use tokio::sync::{Mutex, broadcast};
use tracing::{Span, debug, info, instrument, trace, warn};

use super::{
    FlowId, Verification, VerificationResult, VerificationStore,
    cache::{RequestInfo, VerificationCache},
    event_enums::{AnyEvent, AnyVerificationContent, OutgoingContent},
    requests::{ElsewhereAction, VerificationRequest},
    sas::Sas,
};
use crate::{
    DeviceData, OtherUserIdentityData,
    olm::{PrivateCrossSigningIdentity, StaticAccountData},
    store::{CryptoStoreError, CryptoStoreWrapper},
    types::{
        events::ToDeviceEvents,
        requests::{
            OutgoingRequest, OutgoingVerificationRequest, RoomMessageRequest, ToDeviceRequest,
        },
    },
};

#[derive(Clone, Debug)]
pub struct VerificationMachine {
    pub(crate) store: VerificationStore,
    verifications: VerificationCache,
    requests: Arc<StdRwLock<HashMap<OwnedUserId, HashMap<String, VerificationRequest>>>>,
    /// Changed for Dirac: requests from a device whose keys we don't have
    /// yet, see [`VerificationMachine::retry_requests_awaiting_keys()`].
    awaiting_keys: Arc<StdRwLock<AwaitingKeys>>,
    /// Changed for Dirac: every request another device sends us, see
    /// [`VerificationMachine::incoming_requests()`].
    incoming: broadcast::Sender<VerificationRequest>,
}

/// Changed for Dirac: a verification request set aside until the sender's
/// device keys arrive.
#[derive(Clone, Debug)]
enum WaitingRequest {
    /// Sent in a room.
    Room(AnyMessageLikeEvent),
    /// Sent to our device, as a device of our own that just logged in does:
    /// it can ask before the homeserver told us that it exists.
    ToDevice(Arc<ToDeviceEvents>),
}

impl WaitingRequest {
    /// A copy of the event, if it is a request.
    fn of(event: &AnyEvent<'_>) -> Option<Self> {
        match event {
            AnyEvent::Room(event) => Some(Self::Room((*event).clone())),
            AnyEvent::ToDevice(ToDeviceEvents::KeyVerificationRequest(event)) => {
                Some(Self::ToDevice(Arc::new(ToDeviceEvents::KeyVerificationRequest(
                    event.clone(),
                ))))
            }
            AnyEvent::ToDevice(_) => None,
        }
    }

    fn sender(&self) -> &UserId {
        match self {
            Self::Room(event) => event.sender(),
            Self::ToDevice(event) => event.sender(),
        }
    }

    fn is_in_room(&self) -> bool {
        matches!(self, Self::Room(_))
    }

    /// The flow the request starts.
    fn flow_id(&self) -> Option<FlowId> {
        FlowId::try_from(&AnyEvent::from(self)).ok()
    }
}

impl<'a> From<&'a WaitingRequest> for AnyEvent<'a> {
    fn from(request: &'a WaitingRequest) -> Self {
        match request {
            WaitingRequest::Room(event) => Self::Room(event),
            WaitingRequest::ToDevice(event) => Self::ToDevice(event),
        }
    }
}

/// Changed for Dirac: verification requests set aside until the sender's
/// device keys arrive.
#[derive(Debug, Default)]
struct AwaitingKeys {
    /// The requests, in the order they came.
    events: Vec<WaitingRequest>,
    /// Their senders whose keys haven't been asked for yet.
    to_query: BTreeSet<OwnedUserId>,
    /// The requests a cancel or done ended, by flow and the user who ended
    /// it, and when that came: a request taken out to be retried while its
    /// end came is not taken in after it. With no user, for one in a room,
    /// another device of ours answered, cancelled or finished it, which ends
    /// it whoever asked: a request whose answer came before the request
    /// itself was taken in is not taken in either.
    ended: Vec<(FlowId, Option<OwnedUserId>, Instant)>,
    /// The requests being taken in, by flow and sender, from the check for
    /// their end to being admitted, see [`InFlight`]: their ends are kept
    /// however many others come.
    in_flight: Vec<(FlowId, OwnedUserId)>,
}

impl AwaitingKeys {
    /// Set a request aside, see [`VerificationMachine::await_keys()`].
    fn set_aside(&mut self, event: &WaitingRequest) {
        let Some(flow_id) = event.flow_id() else { return };
        if self.ended(&flow_id, event.sender()) {
            debug!("The verification request ended while it waited for keys, dropping it");
            return;
        }
        if self.events.iter().any(|known| {
            known.sender() == event.sender() && known.flow_id().as_ref() == Some(&flow_id)
        }) {
            return;
        }
        self.make_room_for(event);
        self.to_query.insert(event.sender().to_owned());
        self.events.push(event.clone());
    }

    /// The oldest make room for one more, see [`MAX_AWAITING_KEYS`]: of the
    /// same user, once they have [`MAX_AWAITING_KEYS_OF_USER`] in rooms, or
    /// else of the same kind, so that no request in a room takes the place of
    /// one from a device of ours.
    fn make_room_for(&mut self, event: &WaitingRequest) {
        let same_kind = |known: &&WaitingRequest| known.is_in_room() == event.is_in_room();
        let same_user = |known: &&WaitingRequest| {
            known.is_in_room() && event.is_in_room() && known.sender() == event.sender()
        };
        let (of_kind, of_user) = (
            self.events.iter().filter(same_kind).count(),
            self.events.iter().filter(same_user).count(),
        );
        let oldest = if of_user >= MAX_AWAITING_KEYS_OF_USER {
            self.events.iter().position(|known| same_user(&known))
        } else if of_kind >= MAX_AWAITING_KEYS {
            self.events.iter().position(|known| same_kind(&known))
        } else {
            None
        };
        if let Some(oldest) = oldest {
            self.events.remove(oldest);
        }
    }

    /// Note that a cancel or done from `sender`, or an answer from another
    /// device of ours, ended the request with the given flow, see
    /// [`VerificationMachine::forget_awaiting()`].
    fn note_ended(&mut self, flow_id: &FlowId, sender: Option<&UserId>) {
        // The oldest end makes room, but not that of a request being taken
        // in: it would be admitted after its end. An end noted again, as a
        // room's history read again tells it, only counts from now.
        self.ended.retain(|(.., at)| at.elapsed() < ENDED_KEPT);
        self.ended.retain(|(flow, by, _)| flow != flow_id || by.as_deref() != sender);
        if self.ended.len() >= MAX_ENDED {
            let oldest = self.ended.iter().position(|(flow, by, _)| {
                !self
                    .in_flight
                    .iter()
                    .any(|(f, u)| f == flow && by.as_ref().is_none_or(|by| u == by))
            });
            if let Some(oldest) = oldest {
                self.ended.remove(oldest);
            }
        }
        self.ended.push((flow_id.clone(), sender.map(ToOwned::to_owned), Instant::now()));
    }

    /// Whether a cancel or done from the given user ended the request with
    /// the given flow, see [`VerificationMachine::forget_awaiting()`].
    fn ended(&self, flow_id: &FlowId, sender: &UserId) -> bool {
        self.ended.iter().any(|(flow, by, at)| {
            flow == flow_id
                && by.as_ref().is_none_or(|by| by == sender)
                && at.elapsed() < ENDED_KEPT
        })
    }
}

/// Changed for Dirac: a request being taken in, from the check for its end to
/// being admitted, until dropped, see [`AwaitingKeys::in_flight`].
struct InFlight {
    awaiting_keys: Arc<StdRwLock<AwaitingKeys>>,
    key: (FlowId, OwnedUserId),
}

impl InFlight {
    fn new(
        awaiting_keys: &Arc<StdRwLock<AwaitingKeys>>,
        flow_id: &FlowId,
        sender: &UserId,
    ) -> Self {
        Self::under(awaiting_keys, &mut awaiting_keys.write(), flow_id, sender)
    }

    /// As [`InFlight::new()`], under the lock the caller holds on
    /// `awaiting_keys`, which is `awaiting`.
    fn under(
        awaiting_keys: &Arc<StdRwLock<AwaitingKeys>>,
        awaiting: &mut AwaitingKeys,
        flow_id: &FlowId,
        sender: &UserId,
    ) -> Self {
        let key = (flow_id.clone(), sender.to_owned());
        awaiting.in_flight.push(key.clone());
        Self { awaiting_keys: awaiting_keys.clone(), key }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut awaiting = self.awaiting_keys.write();
        if let Some(index) = awaiting.in_flight.iter().position(|known| *known == self.key) {
            awaiting.in_flight.remove(index);
        }
    }
}

/// Changed for Dirac: the requests a retry took out of those set aside for
/// keys, see [`VerificationMachine::retry_requests_awaiting_keys()`]. Each
/// stays protected by its [`InFlight`] until the retry is done with it; the
/// ones it is not done with when this is dropped are set aside again, unless
/// they ended meanwhile, before their protection ends.
struct TakenOut {
    awaiting_keys: Arc<StdRwLock<AwaitingKeys>>,
    left: VecDeque<(WaitingRequest, InFlight)>,
    /// The senders of the requests taken out whose keys were asked for
    /// already: those whose keys were still to be asked for when the
    /// requests were taken out are not among them.
    asked: BTreeSet<OwnedUserId>,
}

impl TakenOut {
    /// The retry went through every request: the senders of those set aside
    /// again were asked for already, but a sender whose keys were not asked
    /// for yet, or who sent a request meanwhile, still has them asked for.
    fn finish(self) {
        self.awaiting_keys.write().to_query.retain(|sender| !self.asked.contains(sender));
    }

    /// The request the retry is at, if any is left.
    fn current(&self) -> Option<WaitingRequest> {
        self.left.front().map(|(event, _)| event.clone())
    }

    /// The retry is done with the current request: it was taken in, set
    /// aside again or dropped.
    fn done(&mut self) {
        self.left.pop_front();
    }
}

impl Drop for TakenOut {
    fn drop(&mut self) {
        let left = std::mem::take(&mut self.left);
        if left.is_empty() {
            return;
        }
        let mut awaiting = self.awaiting_keys.write();
        let mut protections = Vec::with_capacity(left.len());
        for (event, in_flight) in left {
            awaiting.set_aside(&event);
            protections.push(in_flight);
        }
        drop(awaiting);
        drop(protections);
    }
}

/// Changed for Dirac: how many requests in rooms wait for keys at most, and
/// how many from our own devices, and how many in rooms from one user; the
/// oldest make room.
const MAX_AWAITING_KEYS: usize = 16;
const MAX_AWAITING_KEYS_OF_USER: usize = 4;

/// Changed for Dirac: how many ends of requests are kept at most, the
/// oldest making room, and for how long: a request is taken in up to ten
/// minutes after it was sent, and up to five before, by its clock.
const MAX_ENDED: usize = 64;
const ENDED_KEPT: Duration = Duration::from_secs(15 * 60);

/// Changed for Dirac: how many incoming requests wait for a slow listener.
const INCOMING_CAPACITY: usize = 16;

impl VerificationMachine {
    pub(crate) fn new(
        account: StaticAccountData,
        identity: Arc<Mutex<PrivateCrossSigningIdentity>>,
        store: Arc<CryptoStoreWrapper>,
    ) -> Self {
        Self {
            store: VerificationStore { account, private_identity: identity, inner: store },
            verifications: VerificationCache::new(),
            requests: Default::default(),
            awaiting_keys: Default::default(),
            incoming: broadcast::Sender::new(INCOMING_CAPACITY),
        }
    }

    /// Changed for Dirac: the requests another device sends us, as they are
    /// taken in, whichever way they came: a sync, a room's history, an event
    /// decrypted late, or the keys of the sending device arriving after the
    /// request. A request the machine knew already is not sent again, and
    /// those a reader lagging too far behind missed are skipped. A request
    /// is not `Send` on every target, so this is no `BroadcastStream`.
    pub(crate) fn incoming_requests(&self) -> impl Stream<Item = VerificationRequest> + use<> {
        stream::unfold(self.incoming.subscribe(), |mut receiver| async move {
            loop {
                match receiver.recv().await {
                    Ok(request) => return Some((request, receiver)),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        })
    }

    /// Changed for Dirac: set a request aside until the keys of the device that sent it arrive, unless a cancel or done from the user
    /// who asked ended it, also while it was looked at: one a retry took out
    /// is set aside again only if it is still going.
    ///
    /// Of the requests sent to our device, only those of our own devices wait:
    /// another user asks in a room.
    fn await_keys(&self, event: &WaitingRequest) {
        if !event.is_in_room() && event.sender() != self.own_user_id() {
            debug!("The request is another user's, sent to our device, dropping it");
            return;
        }
        self.awaiting_keys.write().set_aside(event);
    }

    /// Changed for Dirac: drop a request set aside for keys that a cancel or
    /// done of its flow, in its room or sent to our device as it was, from
    /// the user who asked ended: taken in once the keys arrive, it would ask for a verification that is over.
    /// The user who asked is the one whose room events of a request are
    /// taken once it is in, see `get_request()`. An event in our own name is
    /// left to the caller, who can tell whether one of our devices sent it:
    /// in a room, such an event may be one the homeserver made up.
    fn forget_awaiting(&self, flow_id: &FlowId, sender: &UserId) {
        // Another user's never waits, see `await_keys()`.
        if matches!(flow_id, FlowId::ToDevice(_)) && sender != self.own_user_id() {
            return;
        }
        let mut awaiting = self.awaiting_keys.write();
        awaiting.events.retain(|request| {
            request.sender() != sender || request.flow_id().as_ref() != Some(flow_id)
        });
        // Also one a retry took out meanwhile, see `ended_while_away()`.
        awaiting.note_ended(flow_id, Some(sender));
    }

    /// Changed for Dirac: drop a request set aside for keys, or being taken
    /// in, that another device of ours answered, cancelled or finished, from
    /// whoever asked: taken in once the keys arrive, it would ask for a
    /// verification another device took care of. The caller holds the lock
    /// of the requests set aside.
    fn forget_answered_elsewhere(awaiting: &mut AwaitingKeys, flow_id: &FlowId) {
        let FlowId::InRoom(..) = flow_id else { return };
        awaiting.events.retain(|request| request.flow_id().as_ref() != Some(flow_id));
        // Whoever asked, also a request being taken in or not seen yet.
        awaiting.note_ended(flow_id, None);
    }

    /// Changed for Dirac: whether a cancel or done from the user who asked
    /// ended a request before it was taken in, see
    /// `forget_awaiting()`.
    fn ended_while_away(&self, flow_id: &FlowId, sender: &UserId) -> bool {
        self.awaiting_keys.read().ended(flow_id, sender)
    }

    /// Changed for Dirac: take a request in, unless a cancel or done from the
    /// user who asked ended it, in one step with the check: an end processed
    /// before is seen here, and one processed after finds the request. Says
    /// whether the request was new and taken in.
    fn admit_unless_ended(&self, request: VerificationRequest, sender: &UserId) -> bool {
        let awaiting = self.awaiting_keys.write();
        if awaiting.ended(request.flow_id(), sender) {
            debug!(
                flow_id = request.flow_id().as_str(),
                "The verification request ended while it was being taken in, ignoring it"
            );
            return false;
        }
        let admitted = self.insert_request(request);
        drop(awaiting);
        admitted
    }

    /// Changed for Dirac: the senders of requests set aside whose keys should
    /// be asked for, each once.
    pub(crate) fn take_senders_awaiting_keys(&self) -> BTreeSet<OwnedUserId> {
        std::mem::take(&mut self.awaiting_keys.write().to_query)
    }

    /// Changed for Dirac: take the requests that were set aside in again,
    /// after keys arrived. A request whose sender's device is still unknown
    /// is set aside again, and one that has grown too old is dropped.
    ///
    /// Each one taken out is protected until it is taken in or put back, and
    /// whatever the retry does not get to, because a store error or the
    /// caller dropping it stopped it, is put back, unless it ended meanwhile:
    /// see [`TakenOut`].
    pub(crate) async fn retry_requests_awaiting_keys(&self) -> Result<(), CryptoStoreError> {
        let mut taken = self.take_awaiting_keys();
        while let Some(event) = taken.current() {
            self.receive_any_event(&event).await?;
            taken.done();
        }
        taken.finish();
        Ok(())
    }

    /// Changed for Dirac: take the requests set aside out to be retried. Each
    /// counts as being taken in from now on, until its guard is dropped: its
    /// end, if one comes while earlier ones are retried, is kept however
    /// many others come, see [`AwaitingKeys::in_flight`].
    fn take_awaiting_keys(&self) -> TakenOut {
        let mut awaiting = self.awaiting_keys.write();
        let events = std::mem::take(&mut awaiting.events);
        let asked = events
            .iter()
            .map(|event| event.sender())
            .filter(|sender| !awaiting.to_query.contains(*sender))
            .map(ToOwned::to_owned)
            .collect();
        let left = events
            .into_iter()
            .filter_map(|event| {
                let flow_id = event.flow_id()?;
                let in_flight =
                    InFlight::under(&self.awaiting_keys, &mut awaiting, &flow_id, event.sender());
                Some((event, in_flight))
            })
            .collect();
        TakenOut { awaiting_keys: self.awaiting_keys.clone(), left, asked }
    }

    pub(crate) fn own_user_id(&self) -> &UserId {
        &self.store.account.user_id
    }

    pub(crate) fn own_device_id(&self) -> &DeviceId {
        &self.store.account.device_id
    }

    #[instrument(skip(self), fields(flow_id))]
    pub(crate) fn request_to_device_verification(
        &self,
        user_id: &UserId,
        recipient_devices: Vec<OwnedDeviceId>,
        methods: Option<Vec<VerificationMethod>>,
    ) -> (VerificationRequest, OutgoingVerificationRequest) {
        let flow_id = FlowId::from(TransactionId::new());
        Span::current().record("flow_id", flow_id.as_str());

        info!("Creating new to-device VerificationRequest to track sent to-device message");

        let verification = VerificationRequest::new(
            self.verifications.clone(),
            self.store.clone(),
            flow_id,
            user_id,
            recipient_devices,
            methods,
        );

        self.insert_own_request(verification.clone());

        let request = verification.request_to_device();

        (verification, request.into())
    }

    #[instrument(skip_all, fields(other_user_id=?identity.user_id(), flow_id, methods))]
    pub fn request_verification(
        &self,
        identity: &OtherUserIdentityData,
        room_id: &RoomId,
        request_event_id: &EventId,
        methods: Option<Vec<VerificationMethod>>,
    ) -> VerificationRequest {
        let flow_id = FlowId::InRoom(room_id.to_owned(), request_event_id.to_owned());
        Span::current().record("flow_id", flow_id.as_str());

        info!("Creating new in-room VerificationRequest to track sent event {request_event_id}");

        let request = VerificationRequest::new(
            self.verifications.clone(),
            self.store.clone(),
            flow_id,
            identity.user_id(),
            vec![],
            methods,
        );

        self.insert_own_request(request.clone());

        request
    }

    pub async fn start_sas(
        &self,
        device: DeviceData,
    ) -> Result<(Sas, OutgoingVerificationRequest), CryptoStoreError> {
        let identities = self.store.get_identities(device.clone()).await?;
        let (sas, content) = Sas::start(identities, TransactionId::new(), true, None, None);

        let request = match content {
            OutgoingContent::Room(r, c) => {
                RoomMessageRequest { room_id: r, txn_id: TransactionId::new(), content: c }.into()
            }
            OutgoingContent::ToDevice(c) => {
                let request = ToDeviceRequest::with_id(
                    device.user_id(),
                    device.device_id().to_owned(),
                    &c,
                    TransactionId::new(),
                );

                self.verifications.insert_sas(sas.clone());

                request.into()
            }
        };

        Ok((sas, request))
    }

    pub fn get_request(
        &self,
        user_id: &UserId,
        flow_id: impl AsRef<str>,
    ) -> Option<VerificationRequest> {
        self.requests.read().get(user_id)?.get(flow_id.as_ref()).cloned()
    }

    /// Changed for Dirac: the requests other users sent in a room that are
    /// still going on here, whether an application shows them or not: those
    /// whose answers it may want to read again, see
    /// `VerificationMachine::receive_any_event_from()`.
    pub fn open_room_requests(&self) -> Vec<VerificationRequest> {
        self.requests
            .read()
            .values()
            .flat_map(|requests| requests.values())
            .filter(|request| {
                request.room_id().is_some()
                    && !request.we_started()
                    && !request.is_done()
                    && !request.is_cancelled()
                    && !request.is_passive()
            })
            .cloned()
            .collect()
    }

    /// Changed for Dirac: forgets a request, sending nothing: one that is not
    /// to be asked here. Its later events are ignored, and it does not time
    /// out.
    pub fn forget_request(&self, request: &VerificationRequest) {
        let mut requests = self.requests.write();
        let Some(of_user) = requests.get_mut(request.other_user()) else { return };
        let flow_id = request.flow_id();
        if of_user.get(flow_id.as_str()).is_some_and(|known| known.flow_id() == flow_id) {
            of_user.remove(flow_id.as_str());
        }
    }

    pub fn get_requests(&self, user_id: &UserId) -> Vec<VerificationRequest> {
        self.requests.read().get(user_id).map(|v| v.values().cloned().collect()).unwrap_or_default()
    }

    /// Changed for Dirac: add a request this device makes, under the lock
    /// incoming requests are taken in under, which another device's answer
    /// ends requests under: the new request finds a request that answer
    /// ended as ended, see `own_device_answered()`.
    fn insert_own_request(&self, request: VerificationRequest) {
        let awaiting = self.awaiting_keys.write();
        self.insert_request(request);
        drop(awaiting);
    }

    /// Add a new `VerificationRequest` object to the cache. If there are any
    /// existing requests with this user (and different flow_id), both the
    /// existing and new request will be cancelled.
    // Changed for Dirac: whether the request was new. Of two that crossed,
    // only one is cancelled, see `VerificationRequest::counts_over()`.
    fn insert_request(&self, request: VerificationRequest) -> bool {
        if let Some(r) = self.get_request(request.other_user(), request.flow_id().as_str()) {
            debug!(flow_id = r.flow_id().as_str(), "Ignoring known verification request",);
            return false;
        }

        let mut requests = self.requests.write();
        let user_requests = requests.entry(request.other_user().to_owned()).or_default();

        // Cancel all the old verifications requests as well as the new one we
        // have for this user if someone tries to have two verifications going
        // on at once.
        for old_verification in user_requests.values_mut() {
            // Changed for Dirac: a request that is done is not ongoing, and
            // is kept until the next garbage collection. A new request right
            // after one finished used to be cancelled.
            // Nor is one another device of ours answered in our place.
            if !old_verification.is_cancelled()
                && !old_verification.is_done()
                && !old_verification.is_passive()
            {
                // Changed for Dirac: two that crossed leave one going on.
                if let Some(counts) = old_verification.counts_over(&request) {
                    let other = if counts { &request } else { &*old_verification };
                    info!(
                        user_id = ?request.other_user(),
                        flow_id = other.flow_id().as_str(),
                        "Two verification requests crossed. Cancelling the one that does not count."
                    );
                    if let Some(r) = other.cancel() {
                        self.verifications.add_request(r.into())
                    }
                    continue;
                }

                warn!(
                    user_id = ?request.other_user(),
                    old_flow_id = old_verification.flow_id().as_str(),
                    new_flow_id = request.flow_id().as_str(),
                    "Received a new verification request whilst another request \
                    with the same user is ongoing. Cancelling both requests."
                );

                if let Some(r) = old_verification.cancel() {
                    self.verifications.add_request(r.into())
                }

                if let Some(r) = request.cancel() {
                    self.verifications.add_request(r.into())
                }
            }
        }

        // We still want to add the new verification request, in case users want
        // to inspect the verification object a matching
        // `m.key.verification.request` produced.
        user_requests.insert(request.flow_id().as_str().to_owned(), request);
        true
    }

    pub fn get_verification(&self, user_id: &UserId, flow_id: &str) -> Option<Verification> {
        self.verifications.get(user_id, flow_id)
    }

    pub fn get_sas(&self, user_id: &UserId, flow_id: &str) -> Option<Box<Sas>> {
        self.verifications.get_sas(user_id, flow_id)
    }

    fn is_timestamp_valid(timestamp: MilliSecondsSinceUnixEpoch) -> bool {
        // The event should be ignored if the event is older than 10 minutes
        let old_timestamp_threshold: UInt = uint!(600);
        // The event should be ignored if the event is 5 minutes or more into
        // the future.
        let timestamp_threshold: UInt = uint!(300);

        let timestamp = timestamp.as_secs();
        let now = SecondsSinceUnixEpoch::now().get();

        !(now.saturating_sub(timestamp) > old_timestamp_threshold
            || timestamp.saturating_sub(now) > timestamp_threshold)
    }

    fn queue_up_content(
        &self,
        recipient: &UserId,
        recipient_device: &DeviceId,
        content: OutgoingContent,
        request_id: Option<RequestInfo>,
    ) {
        self.verifications.queue_up_content(recipient, recipient_device, content, request_id)
    }

    pub fn mark_request_as_sent(&self, request_id: &TransactionId) {
        self.verifications.mark_request_as_sent(request_id);
    }

    /// Changed for Dirac: see `OlmMachine::comparison_going_on_with()`.
    pub fn comparison_going_on_with(&self, request_id: &TransactionId) -> Option<Sas> {
        self.verifications.going_on_with(request_id)
    }

    /// Changed for Dirac: see `OlmMachine::verification_message_refused()`.
    pub fn message_refused(
        &self,
        request_id: &TransactionId,
        long_enough: Duration,
    ) -> Option<OutgoingVerificationRequest> {
        let sas = self.verifications.refused(request_id, long_enough)?;
        sas.cancel_with_code(CancelCode::from("chat.dirac.not_taken"))
    }

    pub fn outgoing_messages(&self) -> Vec<OutgoingRequest> {
        self.verifications.outgoing_requests()
    }

    pub fn garbage_collect(&self) -> Vec<Raw<AnyToDeviceEvent>> {
        let mut events = vec![];

        let mut requests: Vec<OutgoingVerificationRequest> = {
            let mut requests = self.requests.write();

            for user_verification in requests.values_mut() {
                user_verification.retain(|_, v| !(v.is_done() || v.is_cancelled()));
            }
            requests.retain(|_, v| !v.is_empty());

            requests.values().flatten().filter_map(|(_, v)| v.cancel_if_timed_out()).collect()
        };

        requests.extend(self.verifications.garbage_collect());

        for request in requests {
            if let Ok(OutgoingContent::ToDevice(to_device)) = request.clone().try_into()
                && let AnyToDeviceEventContent::KeyVerificationCancel(content) = *to_device
            {
                let event = ToDeviceEvent::new(self.own_user_id().to_owned(), content);

                events.push(
                    Raw::new(&event)
                        .expect("Failed to serialize m.key_verification.cancel event")
                        .cast(),
                );
            }

            self.verifications.add_verification_request(request)
        }

        events
    }

    /// Changed for Dirac: a device of ours, `device`, answered, cancelled or
    /// finished, in a room, the requests from other users with the given
    /// flow, see [`VerificationMachine::receive_any_event_from()`].
    async fn own_device_answered(
        &self,
        flow_id: &FlowId,
        device: &DeviceId,
        action: ElsewhereAction,
    ) -> Result<(), CryptoStoreError> {
        if !matches!(flow_id, FlowId::InRoom(..)) {
            return Ok(());
        }
        let requests_of_flow = || -> Vec<VerificationRequest> {
            self.requests
                .read()
                .values()
                .filter_map(|requests| requests.get(flow_id.as_str()))
                .filter(|request| request.flow_id() == flow_id && !request.we_started())
                .cloned()
                .collect()
        };

        if device == self.own_device_id() {
            if action == ElsewhereAction::Answered {
                for request in requests_of_flow() {
                    request.answered_here();
                }
            }
            return Ok(());
        }
        if self.store.get_device(self.own_user_id(), device).await?.is_none() {
            debug!(
                device_id = device.as_str(),
                "A verification event came from a device of ours we don't know, ignoring it"
            );
            return Ok(());
        }
        // Read after the lookup, and ended in one step with forgetting those
        // set aside or being taken in, under the lock a request is taken in
        // under: one taken in before is among these and ends before another
        // request can be taken in, which would find it going on; one taken in
        // after finds its end noted, see `admit_unless_ended()`.
        let mut awaiting = self.awaiting_keys.write();
        Self::forget_answered_elsewhere(&mut awaiting, flow_id);
        for request in requests_of_flow() {
            request.end_elsewhere(Some(device.to_owned()), action);
        }
        drop(awaiting);
        Ok(())
    }

    async fn mark_sas_as_done(
        &self,
        sas: &Sas,
        out_content: Option<OutgoingContent>,
    ) -> Result<(), CryptoStoreError> {
        // Changed for Dirac: nothing for a flow cancelled meanwhile.
        let Some(result) = sas.mark_as_done().await? else { return Ok(()) };
        match result {
            VerificationResult::Ok => {
                if let Some(c) = out_content {
                    self.queue_up_content(sas.other_user_id(), sas.other_device_id(), c, None);
                }
            }
            VerificationResult::Cancel(c) => {
                if let Some(r) = sas.cancel_with_code(c) {
                    self.verifications.add_request(r.into());
                }
            }
            VerificationResult::SignatureUpload(r) => {
                self.verifications.add_request(r.into());

                if let Some(c) = out_content {
                    self.queue_up_content(sas.other_user_id(), sas.other_device_id(), c, None);
                }
            }
        }

        Ok(())
    }

    pub async fn receive_any_event(
        &self,
        event: impl Into<AnyEvent<'_>>,
    ) -> Result<(), CryptoStoreError> {
        self.receive_any_event_from(event, None).await
    }

    /// Changed for Dirac: as [`VerificationMachine::receive_any_event()`],
    /// for a room event that the caller tied to `sending_device`, the device
    /// of its sender that sent it: it was decrypted with a room key of that
    /// device, or it is a plaintext event in a room known not to be
    /// encrypted, naming it. When it is another device of ours that answered,
    /// cancelled or finished a request from another user, the request ends
    /// here, in the order the events come, see
    /// `VerificationRequest::end_elsewhere()`; when it is this device's own
    /// answer coming back first, a later answer from another device is the
    /// spare one. When one device of another user answered our request, the
    /// events their other devices send for it are not taken: a device that
    /// answered too, before it could read the first answer, goes on with a
    /// verification of its own, and its key, MAC or cancel would end ours.
    #[instrument(skip_all, fields(flow_id))]
    pub async fn receive_any_event_from(
        &self,
        event: impl Into<AnyEvent<'_>>,
        sending_device: Option<&DeviceId>,
    ) -> Result<(), CryptoStoreError> {
        let event = event.into();

        let Ok(flow_id) = FlowId::try_from(&event) else {
            // This isn't a verification event, return early.
            return Ok(());
        };
        Span::current().record("flow_id", flow_id.as_str());

        let flow_id_mismatch = || {
            warn!(
                flow_id = flow_id.as_str(),
                "Received a verification event with a mismatched flow id, \
                 the verification object was created for a in-room \
                 verification but an event was received over to-device \
                 messaging or vice versa"
            );
        };

        let event_sent_from_us = |event: &AnyEvent<'_>, from_device: &DeviceId| {
            if event.sender() == self.store.account.user_id {
                from_device == self.store.account.device_id || event.is_room_event()
            } else {
                false
            }
        };

        let Some(content) = event.verification_content() else { return Ok(()) };

        // Changed for Dirac: see above.
        let elsewhere = match &content {
            AnyVerificationContent::Ready(_) | AnyVerificationContent::Start(_) => {
                Some(ElsewhereAction::Answered)
            }
            AnyVerificationContent::Cancel(_) => Some(ElsewhereAction::Cancelled),
            AnyVerificationContent::Done(_) => Some(ElsewhereAction::Done),
            _ => None,
        };
        if event.is_room_event()
            && event.sender() == self.own_user_id()
            && let Some(own_device) = sending_device
            && let Some(action) = elsewhere
        {
            self.own_device_answered(&flow_id, own_device, action).await?;
        }

        // Changed for Dirac: see above.
        if event.is_room_event()
            && event.sender() != self.own_user_id()
            && let Some(device) = sending_device
            && !matches!(content, AnyVerificationContent::Request(_))
            && let Some(request) = self.get_request(event.sender(), flow_id.as_str())
            && request.we_started()
            && request.other_device_id().is_some_and(|answered| answered != device)
        {
            debug!(
                ?device,
                "Another device of the user who answered our request sent an event for it, \
                 ignoring it"
            );
            return Ok(());
        }

        match &content {
            AnyVerificationContent::Request(r) => {
                info!(
                    sender = ?event.sender(),
                    from_device = r.from_device().as_str(),
                    "Received a new verification request",
                );

                let Some(timestamp) = event.timestamp() else {
                    warn!(
                        from_device = r.from_device().as_str(),
                        "The key verification request didn't contain a valid timestamp"
                    );
                    return Ok(());
                };

                if !Self::is_timestamp_valid(timestamp) {
                    info!(
                        from_device = r.from_device().as_str(),
                        ?timestamp,
                        "The received verification request was too old or too far into the future",
                    );
                    return Ok(());
                }

                if event_sent_from_us(&event, r.from_device()) {
                    trace!(
                        from_device = r.from_device().as_str(),
                        "The received verification request was sent by us, ignoring it",
                    );
                    return Ok(());
                }

                // In-room requests are visible to every room member, but only
                // the user named in `to` should act on them.
                if let Some(to) = r.to()
                    && to != self.store.account.user_id
                {
                    trace!(
                        from_device = r.from_device().as_str(),
                        ?to,
                        "The received verification request isn't intended for us, ignoring it",
                    );
                    return Ok(());
                }

                // Changed for Dirac: a request that ended while it waited for
                // keys, also one a retry had taken out when its end came.
                if self.ended_while_away(&flow_id, event.sender()) {
                    debug!("The verification request has ended already, ignoring it");
                    return Ok(());
                }
                // Its end is kept until it is admitted, see `forget_awaiting()`.
                let _in_flight = InFlight::new(&self.awaiting_keys, &flow_id, event.sender());

                let Some(device_data) =
                    self.store.get_device(event.sender(), r.from_device()).await?
                else {
                    // Changed for Dirac: a request in a room we just joined
                    // can come before we have the sender's keys, and so can
                    // one a device of ours that just logged in sends to this
                    // one, always so when it did both while this device was
                    // not syncing. It is set aside until they arrive, instead
                    // of being lost.
                    info!(
                        "Got a verification request from a device we don't know yet, waiting \
                         for its keys"
                    );
                    if let Some(request) = WaitingRequest::of(&event) {
                        self.await_keys(&request);
                    }
                    return Ok(());
                };

                let request = VerificationRequest::from_request(
                    self.verifications.clone(),
                    self.store.clone(),
                    event.sender(),
                    flow_id,
                    r,
                    device_data,
                )
                // Changed for Dirac: when it was sent, see `sent_at()`.
                .sent(event.timestamp());

                // Changed for Dirac: the request is announced, see
                // `incoming_requests()`. An end that came while the device
                // was looked up is checked in one step with taking it in.
                if self.admit_unless_ended(request.clone(), event.sender()) {
                    let _ = self.incoming.send(request);
                }
            }
            AnyVerificationContent::Cancel(c) => {
                // Changed for Dirac: also one still waiting for keys.
                self.forget_awaiting(&flow_id, event.sender());

                // Changed for Dirac: matched by the whole flow, as a ready or
                // a done is: a cancel sent to our device doesn't end a
                // request in a room whose event ID is its transaction ID.
                if let Some(verification) = self.get_request(event.sender(), flow_id.as_str())
                    && verification.flow_id() == &flow_id
                {
                    verification.receive_cancel(event.sender(), c);
                }

                if let Some(verification) = self.get_verification(event.sender(), flow_id.as_str())
                    && match &verification {
                        Verification::SasV1(sas) => sas.flow_id() == &flow_id,
                        #[cfg(feature = "qrcode")]
                        Verification::QrV1(qr) => qr.flow_id() == &flow_id,
                    }
                {
                    match verification {
                        Verification::SasV1(sas) => {
                            // This won't produce an outgoing content
                            let _ = sas.receive_any_event(event.sender(), &content);
                        }
                        #[cfg(feature = "qrcode")]
                        Verification::QrV1(qr) => qr.receive_cancel(event.sender(), c),
                    }
                }
            }
            AnyVerificationContent::Ready(c) => {
                let Some(request) = self.get_request(event.sender(), flow_id.as_str()) else {
                    return Ok(());
                };

                if request.flow_id() == &flow_id {
                    if let Some(device_data) =
                        self.store.get_device(event.sender(), c.from_device()).await?
                    {
                        request.receive_ready(event.sender(), c, device_data);
                    } else {
                        warn!("Could not retrieve the data for the accepting device, ignoring it");
                    }
                } else {
                    flow_id_mismatch();
                }
            }
            AnyVerificationContent::Start(c) => {
                if let Some(request) = self.get_request(event.sender(), flow_id.as_str()) {
                    if request.flow_id() == &flow_id {
                        Box::pin(request.receive_start(event.sender(), c)).await?
                    } else {
                        flow_id_mismatch();
                    }
                } else if let FlowId::ToDevice(_) = flow_id {
                    // TODO remove this soon, this has been deprecated by
                    // MSC3122
                    // https://github.com/matrix-org/matrix-doc/pull/3122
                    if let Some(device) =
                        self.store.get_device(event.sender(), c.from_device()).await?
                    {
                        let identities = self.store.get_identities(device).await?;

                        match Sas::from_start_event(flow_id, c, identities, None, false) {
                            Ok(sas) => {
                                self.verifications.insert_sas(sas);
                            }
                            Err(cancellation) => self.queue_up_content(
                                event.sender(),
                                c.from_device(),
                                cancellation,
                                None,
                            ),
                        }
                    }
                }
            }
            AnyVerificationContent::Accept(_) | AnyVerificationContent::Key(_) => {
                let Some(sas) = self.get_sas(event.sender(), flow_id.as_str()) else {
                    return Ok(());
                };

                if sas.flow_id() != &flow_id {
                    flow_id_mismatch();
                    return Ok(());
                }

                let Some((content, request_info)) = sas.receive_any_event(event.sender(), &content)
                else {
                    return Ok(());
                };

                // Changed for Dirac: dropped if the comparison is cancelled
                // before it went out.
                self.verifications.queue_up_for(&sas, content, request_info);
            }
            AnyVerificationContent::Mac(_) => {
                let Some(s) = self.get_sas(event.sender(), flow_id.as_str()) else { return Ok(()) };

                if s.flow_id() != &flow_id {
                    flow_id_mismatch();
                    return Ok(());
                }

                let content = s.receive_any_event(event.sender(), &content);

                if s.reached_done() {
                    Box::pin(self.mark_sas_as_done(&s, content.map(|(c, _)| c))).await?;

                    // Changed for Dirac: the other side's done came before
                    // this MAC, and ends the request now that the comparison
                    // is done; it does not come again.
                    if s.is_done()
                        && let Some(request) = self.get_request(event.sender(), flow_id.as_str())
                        && request.flow_id() == &flow_id
                    {
                        request.receive_done(event.sender());
                    }
                } else {
                    // Even if we are not done (yet), there might be content to
                    // send out, e.g. in the case where we are done with our
                    // side of the verification process, but the other side has
                    // not yet sent their "done".
                    let Some((content, request_id)) = content else { return Ok(()) };

                    // Changed for Dirac: as above.
                    self.verifications.queue_up_for(&s, content, request_id);
                }
            }
            #[cfg_attr(not(feature = "qrcode"), allow(unused_variables))]
            AnyVerificationContent::Done(c) => {
                // Changed for Dirac: also one still waiting for keys.
                self.forget_awaiting(&flow_id, event.sender());

                // Changed for Dirac: the method takes the other side's done
                // first, and the request is done only once the method is, with
                // what it verified stored. The other side saying so is not
                // enough: it may say so before anything was compared here, or
                // the result may be refused.
                let verification = self.get_verification(event.sender(), flow_id.as_str());
                // Changed for Dirac: the method and the request are those of
                // this flow, room included, as for the other events: the same
                // ID sent to the device or in another room is another flow.
                if verification.as_ref().is_some_and(|v| v.full_flow_id() != &flow_id) {
                    flow_id_mismatch();
                    return Ok(());
                }

                match &verification {
                    Some(Verification::SasV1(sas)) => {
                        let content = sas.receive_any_event(event.sender(), &content);

                        if sas.reached_done() {
                            Box::pin(self.mark_sas_as_done(sas, content.map(|(c, _)| c))).await?;
                        }
                    }
                    #[cfg(feature = "qrcode")]
                    Some(Verification::QrV1(qr)) => {
                        let (cancellation, request) = Box::pin(qr.receive_done(c)).await?;

                        if let Some(c) = cancellation {
                            self.verifications.add_request(c.into())
                        }

                        if let Some(s) = request {
                            self.verifications.add_request(s.into())
                        }
                    }
                    None => {}
                }

                // A request no method of ours runs in, because another of our
                // devices answered it, ends when the other side says so.
                if verification.as_ref().is_none_or(Verification::is_done)
                    && let Some(request) = self.get_request(event.sender(), flow_id.as_str())
                    && request.flow_id() == &flow_id
                {
                    request.receive_done(event.sender());
                }
            }
        }

        Ok(())
    }

    /**
     * Utility function to build the public identity (i.e., an
     * [`OwnUserIdentityData`]) corresponding to the private identity
     * stored in the `VerificationStore`.
     */
    #[cfg(test)]
    pub async fn get_own_user_identity_data(
        &self,
    ) -> Result<crate::OwnUserIdentityData, crate::SignatureError> {
        self.store.private_identity.lock().await.to_public_identity().await
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use assert_matches::assert_matches;
    use matrix_sdk_test::{async_test, event_factory::EventFactory};
    use ruma::{
        DeviceId, EventId, MilliSecondsSinceUnixEpoch, TransactionId, UserId, device_id, event_id,
        events::{
            AnyMessageLikeEvent, AnyToDeviceEventContent,
            key::verification::done::{
                KeyVerificationDoneEventContent, ToDeviceKeyVerificationDoneEventContent,
            },
            relation::Reference,
            room::message::{MessageType, RoomMessageEventContent},
        },
        room_id, user_id,
    };
    use tokio::sync::Mutex;

    use super::{Sas, VerificationMachine};
    use crate::{
        Account, DeviceData, SasState, VerificationRequest,
        olm::PrivateCrossSigningIdentity,
        store::{
            CryptoStoreWrapper, MemoryStore,
            types::{Changes, DeviceChanges},
        },
        types::{events::ToDeviceEvents, requests::OutgoingVerificationRequest},
        verification::{
            FlowId, VerificationStore,
            cache::VerificationCache,
            event_enums::{
                AcceptContent, CancelContent, DoneContent, KeyContent, MacContent, OutgoingContent,
                ReadyContent,
            },
            requests::{ElsewhereAction, EndedElsewhere},
            tests::{
                alice_device_id, alice_id, bob_device_id, bob_id, setup_stores,
                wrap_any_to_device_content,
            },
        },
    };

    async fn verification_machine() -> (VerificationMachine, VerificationStore) {
        let (_account, store, _bob, bob_store) = setup_stores().await;

        (machine_over(store), bob_store)
    }

    fn machine_over(store: VerificationStore) -> VerificationMachine {
        VerificationMachine {
            store,
            verifications: VerificationCache::new(),
            requests: Default::default(),
            awaiting_keys: Default::default(),
            incoming: tokio::sync::broadcast::Sender::new(super::INCOMING_CAPACITY),
        }
    }

    async fn setup_verification_machine() -> (VerificationMachine, Sas) {
        let (machine, bob_store) = verification_machine().await;

        let alice_device =
            bob_store.get_device(alice_id(), alice_device_id()).await.unwrap().unwrap();

        let identities = bob_store.get_identities(alice_device).await.unwrap();
        let (bob_sas, start_content) =
            Sas::start(identities, TransactionId::new(), true, None, None);

        machine
            .receive_any_event(&wrap_any_to_device_content(bob_sas.user_id(), start_content))
            .await
            .unwrap();

        (machine, bob_sas)
    }

    #[async_test]
    async fn test_create() {
        let alice = Account::with_device_id(alice_id(), alice_device_id());
        let identity = Arc::new(Mutex::new(PrivateCrossSigningIdentity::empty(alice_id())));
        let _ = VerificationMachine::new(
            alice.static_data,
            identity,
            Arc::new(CryptoStoreWrapper::new(alice_id(), alice_device_id(), MemoryStore::new())),
        );
    }

    #[async_test]
    async fn test_full_flow() {
        let (alice_machine, bob) = setup_verification_machine().await;

        let alice = alice_machine.get_sas(bob.user_id(), bob.flow_id().as_str()).unwrap();

        let request = alice.accept().unwrap();

        let content = OutgoingContent::try_from(request).unwrap();
        let content = AcceptContent::try_from(&content).unwrap().into();

        let (content, request_info) = bob.receive_any_event(alice.user_id(), &content).unwrap();

        let event = wrap_any_to_device_content(bob.user_id(), content);

        assert!(alice_machine.verifications.outgoing_requests().is_empty());
        alice_machine.receive_any_event(&event).await.unwrap();
        assert!(!alice_machine.verifications.outgoing_requests().is_empty());

        let request = alice_machine.verifications.outgoing_requests().first().cloned().unwrap();
        let txn_id = request.request_id().to_owned();
        let content = OutgoingContent::try_from(request).unwrap();
        let content = KeyContent::try_from(&content).unwrap().into();

        alice_machine.mark_request_as_sent(&txn_id);

        assert!(bob.receive_any_event(alice.user_id(), &content).is_none());

        assert!(alice.emoji().is_some());
        // Bob can only show the emoji if it marks the request carrying the
        // m.key.verification.key event as sent.
        assert!(bob.emoji().is_none());
        bob.mark_request_as_sent(&request_info.unwrap().request_id);
        assert!(bob.emoji().is_some());
        assert_eq!(alice.emoji(), bob.emoji());

        let mut requests = alice.confirm().await.unwrap().0;
        assert!(requests.len() == 1);
        let request = requests.pop().unwrap();
        let content = OutgoingContent::try_from(request).unwrap();
        let content = MacContent::try_from(&content).unwrap().into();
        bob.receive_any_event(alice.user_id(), &content);

        let mut requests = bob.confirm().await.unwrap().0;
        assert!(requests.len() == 1);
        let request = requests.pop().unwrap();
        let content = OutgoingContent::try_from(request).unwrap();
        let content = MacContent::try_from(&content).unwrap().into();
        alice.receive_any_event(bob.user_id(), &content);
        // Changed for Dirac: done once what it verified is stored, as the
        // machine does after taking the event in.
        assert!(!alice.is_done());
        alice.mark_as_done().await.unwrap();

        assert!(alice.is_done());
        assert!(bob.is_done());
    }

    #[cfg(not(target_os = "macos"))]
    #[expect(clippy::unchecked_time_subtraction)]
    #[async_test]
    async fn test_timing_out() {
        use ruma::time::Instant;

        let (alice_machine, bob) = setup_verification_machine().await;
        let alice = alice_machine.get_sas(bob.user_id(), bob.flow_id().as_str()).unwrap();

        assert!(!alice.timed_out());
        assert!(alice_machine.verifications.outgoing_requests().is_empty());

        // This line panics on macOS, so we're disabled for now.
        alice.set_creation_time(Instant::now() - Duration::from_secs(60 * 15));
        assert!(alice.timed_out());
        assert!(alice_machine.verifications.outgoing_requests().is_empty());
        alice_machine.garbage_collect();
        assert!(!alice_machine.verifications.outgoing_requests().is_empty());
        alice_machine.garbage_collect();
        assert!(alice_machine.verifications.is_empty());
    }

    /// Test to ensure that we cancel both verifications if a second one gets
    /// started while another one is going on.
    #[async_test]
    async fn test_double_verification_cancellation() {
        let (machine, bob_store) = verification_machine().await;

        let alice_device =
            bob_store.get_device(alice_id(), alice_device_id()).await.unwrap().unwrap();
        let identities = bob_store.get_identities(alice_device).await.unwrap();

        // Start the first sas verification.
        let (bob_sas, start_content) =
            Sas::start(identities.clone(), TransactionId::new(), true, None, None);

        machine
            .receive_any_event(&wrap_any_to_device_content(bob_sas.user_id(), start_content))
            .await
            .unwrap();

        let alice_sas = machine.get_sas(bob_sas.user_id(), bob_sas.flow_id().as_str()).unwrap();

        // We're not yet cancelled.
        assert!(!alice_sas.is_cancelled());

        let second_transaction_id = TransactionId::new();
        let (bob_sas, start_content) =
            Sas::start(identities, second_transaction_id.clone(), true, None, None);
        machine
            .receive_any_event(&wrap_any_to_device_content(bob_sas.user_id(), start_content))
            .await
            .unwrap();

        let second_sas = machine.get_sas(bob_sas.user_id(), bob_sas.flow_id().as_str()).unwrap();

        // Make sure we fetched the new one.
        assert_eq!(second_sas.flow_id().as_str(), second_transaction_id);

        // Make sure both of them are cancelled.
        assert!(alice_sas.is_cancelled());
        assert!(second_sas.is_cancelled());
    }

    /// Test to ensure that we cancel both verification requests if a second one
    /// gets started while another one is going on.
    #[async_test]
    async fn test_double_verification_request_cancellation() {
        let (machine, bob_store) = verification_machine().await;

        // Start the first verification request.
        let flow_id = FlowId::ToDevice("TEST_FLOW_ID".into());

        let bob_request = VerificationRequest::new(
            VerificationCache::new(),
            bob_store.clone(),
            flow_id.clone(),
            alice_id(),
            vec![],
            None,
        );

        let request = bob_request.request_to_device();
        let content: OutgoingContent = request.try_into().unwrap();

        machine
            .receive_any_event(&wrap_any_to_device_content(bob_request.own_user_id(), content))
            .await
            .unwrap();

        let alice_request =
            machine.get_request(bob_request.own_user_id(), bob_request.flow_id().as_str()).unwrap();

        // We're not yet cancelled.
        assert!(!alice_request.is_cancelled());

        let second_transaction_id = TransactionId::new();
        let bob_request = VerificationRequest::new(
            VerificationCache::new(),
            bob_store,
            second_transaction_id.clone().into(),
            alice_id(),
            vec![],
            None,
        );

        let request = bob_request.request_to_device();
        let content: OutgoingContent = request.try_into().unwrap();

        machine
            .receive_any_event(&wrap_any_to_device_content(bob_request.own_user_id(), content))
            .await
            .unwrap();

        let second_request =
            machine.get_request(bob_request.own_user_id(), bob_request.flow_id().as_str()).unwrap();

        // Make sure we fetched the new one.
        assert_eq!(second_request.flow_id().as_str(), second_transaction_id);

        // Make sure both of them are cancelled.
        assert!(alice_request.is_cancelled());
        assert!(second_request.is_cancelled());
    }

    /// Changed for Dirac: the messages the machine queued, marked as sent.
    fn sent_by(machine: &VerificationMachine) -> Vec<OutgoingContent> {
        machine
            .verifications
            .outgoing_requests()
            .into_iter()
            .filter_map(|request| {
                machine.mark_request_as_sent(request.request_id());
                OutgoingContent::try_from(request).ok()
            })
            .collect()
    }

    /// Changed for Dirac: Bob asks Alice's machine to verify, Alice accepts,
    /// Bob starts comparing emoji, and they exchange keys. Bob's side is
    /// driven by hand. Returns Alice's request and both comparisons.
    async fn compare_with_bob(
        machine: &VerificationMachine,
        bob_store: &VerificationStore,
        flow_id: &str,
    ) -> (VerificationRequest, Box<Sas>, Sas) {
        let alice_device =
            bob_store.get_device(alice_id(), alice_device_id()).await.unwrap().unwrap();
        let to_alice = |content: OutgoingContent| wrap_any_to_device_content(bob_id(), content);

        let bob_request = VerificationRequest::new(
            VerificationCache::new(),
            bob_store.clone(),
            FlowId::ToDevice(flow_id.into()),
            alice_id(),
            vec![],
            None,
        );
        let content: OutgoingContent = bob_request.request_to_device().try_into().unwrap();
        machine.receive_any_event(&to_alice(content)).await.unwrap();
        let alice_request = machine.get_request(bob_id(), flow_id).unwrap();

        let content: OutgoingContent = alice_request.accept().unwrap().try_into().unwrap();
        let ready = ReadyContent::try_from(&content).unwrap();
        bob_request.receive_ready(alice_id(), &ready, alice_device);
        let (bob_sas, request) = bob_request.start_sas().await.unwrap().unwrap();
        machine.receive_any_event(&to_alice(request.try_into().unwrap())).await.unwrap();
        let alice_sas = machine.get_sas(bob_id(), flow_id).unwrap();

        let content: OutgoingContent = alice_sas.accept().unwrap().try_into().unwrap();
        let (content, info) = bob_sas
            .receive_any_event(alice_id(), &AcceptContent::try_from(&content).unwrap().into())
            .unwrap();
        bob_sas.mark_request_as_sent(&info.unwrap().request_id);
        machine.receive_any_event(&to_alice(content)).await.unwrap();
        for content in sent_by(machine) {
            bob_sas.receive_any_event(alice_id(), &KeyContent::try_from(&content).unwrap().into());
        }
        assert_eq!(alice_sas.emoji(), bob_sas.emoji());

        (alice_request, alice_sas, bob_sas)
    }

    /// Changed for Dirac: both confirm, and the comparison runs to its end.
    async fn confirm_with_bob(machine: &VerificationMachine, alice_sas: &Sas, bob_sas: &Sas) {
        for request in alice_sas.confirm().await.unwrap().0 {
            let content = OutgoingContent::try_from(request).unwrap();
            bob_sas.receive_any_event(alice_id(), &MacContent::try_from(&content).unwrap().into());
        }
        for request in bob_sas.confirm().await.unwrap().0 {
            let event = wrap_any_to_device_content(bob_id(), request.try_into().unwrap());
            machine.receive_any_event(&event).await.unwrap();
        }
        for content in sent_by(machine) {
            if let Ok(done) = DoneContent::try_from(&content) {
                bob_sas.receive_any_event(alice_id(), &done.into());
            }
        }
    }

    /// Changed for Dirac: a verification request that is done does not
    /// cancel a new one from the same user before the next garbage collection
    /// drops it, and the new one runs to its end.
    #[async_test]
    async fn test_new_verification_request_after_a_finished_one() {
        let (machine, bob_store) = verification_machine().await;

        let (first_request, first_sas, bob_sas) =
            compare_with_bob(&machine, &bob_store, "FIRST_FLOW_ID").await;
        confirm_with_bob(&machine, &first_sas, &bob_sas).await;
        assert!(first_sas.is_done());
        assert!(first_request.is_done());

        // Bob asks again at once, and they verify again.
        let (second_request, second_sas, bob_sas) =
            compare_with_bob(&machine, &bob_store, "SECOND_FLOW_ID").await;
        assert!(!second_request.is_cancelled());
        assert!(!second_sas.is_cancelled());
        confirm_with_bob(&machine, &second_sas, &bob_sas).await;
        assert!(second_sas.is_done());
        assert!(second_request.is_done());

        // The finished one stays done.
        assert!(first_sas.is_done());
        assert!(first_request.is_done());
    }

    /// Changed for Dirac: the other side saying that it is done does not make
    /// a request done before its comparison is.
    #[async_test]
    async fn test_done_before_the_comparison_does_not_finish_the_request() {
        let (machine, bob_store) = verification_machine().await;
        let (request, alice_sas, _bob_sas) =
            compare_with_bob(&machine, &bob_store, "FLOW_ID").await;

        let content = OutgoingContent::from(AnyToDeviceEventContent::KeyVerificationDone(
            ToDeviceKeyVerificationDoneEventContent::new("FLOW_ID".into()),
        ));
        machine.receive_any_event(&wrap_any_to_device_content(bob_id(), content)).await.unwrap();

        assert!(!request.is_done());
        assert!(!alice_sas.is_done());
        assert_matches!(alice_sas.state(), SasState::KeysExchanged { .. });
    }

    /// Changed for Dirac: Bob's done overtook his MAC. Nothing is verified by
    /// the done alone, and the MAC then ends the comparison, for the done does
    /// not come again.
    #[async_test]
    async fn test_a_done_before_the_mac_ends_the_comparison_with_the_mac() {
        let (machine, bob_store) = verification_machine().await;
        let (request, alice_sas, bob_sas) = compare_with_bob(&machine, &bob_store, "FLOW_ID").await;

        for request in alice_sas.confirm().await.unwrap().0 {
            let content = OutgoingContent::try_from(request).unwrap();
            bob_sas.receive_any_event(alice_id(), &MacContent::try_from(&content).unwrap().into());
        }
        let mut from_bob = bob_sas.confirm().await.unwrap().0;
        assert_eq!(from_bob.len(), 2, "Bob's MAC and done");
        let receive = async |request: OutgoingVerificationRequest| {
            let event = wrap_any_to_device_content(bob_id(), request.try_into().unwrap());
            machine.receive_any_event(&event).await.unwrap();
        };

        receive(from_bob.pop().unwrap()).await;
        assert!(!alice_sas.is_done() && !request.is_done());
        assert_matches!(alice_sas.state(), SasState::Confirmed);
        assert!(alice_sas.verified_devices().is_none(), "a done verifies nothing");
        assert!(sent_by(&machine).is_empty());

        receive(from_bob.pop().unwrap()).await;
        assert!(alice_sas.is_done() && request.is_done());
        assert!(alice_sas.verified_devices().unwrap().contains(alice_sas.other_device()));
        let sent = sent_by(&machine);
        assert_eq!(sent.iter().filter(|c| DoneContent::try_from(*c).is_ok()).count(), 1);
    }

    /// Changed for Dirac: Bob's MAC comes while Alice's is on its way. Her
    /// done is due then, and waits until her MAC was sent: Bob's side takes
    /// them in that order only.
    #[async_test]
    async fn test_our_done_waits_for_our_mac_to_be_sent() {
        let (machine, bob_store) = verification_machine().await;
        let (request, alice_sas, bob_sas) = compare_with_bob(&machine, &bob_store, "FLOW_ID").await;

        let mut mac = Vec::new();
        alice_sas.confirm_holding_done(|kept| mac = kept).await.unwrap();
        for request in bob_sas.confirm().await.unwrap().0 {
            let event = wrap_any_to_device_content(bob_id(), request.try_into().unwrap());
            machine.receive_any_event(&event).await.unwrap();
        }
        assert!(sent_by(&machine).is_empty(), "her MAC is still on its way");

        for request in mac {
            let content = OutgoingContent::try_from(request).unwrap();
            let (done, _) = bob_sas
                .receive_any_event(alice_id(), &MacContent::try_from(&content).unwrap().into())
                .unwrap();
            let event = wrap_any_to_device_content(bob_id(), done);
            machine.receive_any_event(&event).await.unwrap();
        }
        assert!(alice_sas.is_done() && request.is_done());

        let done = OutgoingContent::try_from(alice_sas.release_done(|| true).unwrap()).unwrap();
        bob_sas.receive_any_event(alice_id(), &DoneContent::try_from(&done).unwrap().into());
        assert!(bob_sas.reached_done());
        assert!(alice_sas.release_done(|| true).is_none(), "said once");
    }

    /// Changed for Dirac: Alice cancels while an answer of her machine waits
    /// to go out: of the two, the other side is sent the cancel alone.
    #[async_test]
    async fn test_what_waits_to_go_out_is_dropped_with_a_cancel() {
        let (machine, bob_store) = verification_machine().await;
        let (_request, alice_sas, bob_sas) =
            compare_with_bob(&machine, &bob_store, "FLOW_ID").await;
        alice_sas.confirm().await.unwrap();
        for request in bob_sas.confirm().await.unwrap().0 {
            let event = wrap_any_to_device_content(bob_id(), request.try_into().unwrap());
            machine.receive_any_event(&event).await.unwrap();
        }
        assert_eq!(machine.outgoing_messages().len(), 1, "her done");

        assert!(alice_sas.cancel().is_some());
        assert!(machine.outgoing_messages().is_empty());
    }

    /// Changed for Dirac: the homeserver refuses an answer of Alice's machine.
    /// It is kept for a while, and then the verification is cancelled.
    #[async_test]
    async fn test_an_answer_that_stays_refused_ends_the_verification() {
        let (machine, bob_store) = verification_machine().await;
        let (request, alice_sas, bob_sas) = compare_with_bob(&machine, &bob_store, "FLOW_ID").await;
        alice_sas.confirm().await.unwrap();
        for request in bob_sas.confirm().await.unwrap().0 {
            let event = wrap_any_to_device_content(bob_id(), request.try_into().unwrap());
            machine.receive_any_event(&event).await.unwrap();
        }
        let done = machine.outgoing_messages()[0].request_id().to_owned();

        assert!(machine.message_refused(&done, Duration::from_secs(60)).is_none());
        assert_eq!(machine.outgoing_messages().len(), 1);
        assert!(!alice_sas.is_cancelled());

        let cancel = machine.message_refused(&done, Duration::ZERO).unwrap();
        assert!(cancel.is_cancel());
        assert!(machine.outgoing_messages().is_empty());
        assert!(alice_sas.is_cancelled() && request.is_cancelled());
        assert!(machine.message_refused(&done, Duration::ZERO).is_none());
    }

    /// Changed for Dirac: a message of the other side that does not fit makes
    /// us cancel the comparison: its request ends with it, and the cancel goes
    /// out.
    #[async_test]
    async fn test_a_request_ends_with_the_comparison_we_cancelled() {
        let (machine, bob_store) = verification_machine().await;
        let (request, alice_sas, bob_sas) = compare_with_bob(&machine, &bob_store, "FLOW_ID").await;
        alice_sas.confirm().await.unwrap();
        for mac in bob_sas.confirm().await.unwrap().0 {
            let OutgoingVerificationRequest::ToDevice(mac) = mac else { panic!("to a device") };
            let content = mac.messages.values().next().unwrap().values().next().unwrap();
            let mut content: serde_json::Value =
                serde_json::from_str(content.json().get()).unwrap();
            content["keys"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
            let content = serde_json::from_value(content).unwrap();
            let content = AnyToDeviceEventContent::KeyVerificationMac(content).into();
            let event = wrap_any_to_device_content(bob_id(), content);
            machine.receive_any_event(&event).await.unwrap();
        }

        assert!(alice_sas.is_cancelled());
        assert!(request.is_cancelled());
        assert_eq!(
            request.cancel_info().unwrap().cancel_code(),
            alice_sas.cancel_info().unwrap().cancel_code()
        );
        assert_eq!(machine.outgoing_messages().len(), 1, "the cancel");
    }

    /// Changed for Dirac: a done in a room, for an event whose ID is the
    /// transaction ID of a verification sent to the device, belongs to
    /// another flow, and does not end the verification.
    #[async_test]
    async fn test_done_of_another_flow_with_the_same_id_is_ignored() {
        let (machine, bob_store) = verification_machine().await;
        let (request, alice_sas, bob_sas) =
            compare_with_bob(&machine, &bob_store, "$flow:example.org").await;

        // Both say that the emoji match; Bob's done has not come yet.
        for request in alice_sas.confirm().await.unwrap().0 {
            let content = OutgoingContent::try_from(request).unwrap();
            bob_sas.receive_any_event(alice_id(), &MacContent::try_from(&content).unwrap().into());
        }
        let mut bob_done = None;
        for request in bob_sas.confirm().await.unwrap().0 {
            let content = OutgoingContent::try_from(request).unwrap();
            if DoneContent::try_from(&content).is_ok() {
                bob_done = Some(content);
            } else {
                let event = wrap_any_to_device_content(bob_id(), content);
                machine.receive_any_event(&event).await.unwrap();
            }
        }
        assert!(!alice_sas.is_done());

        // A done in a room, from Bob, for an event with that ID.
        let content = KeyVerificationDoneEventContent::new(Reference::new(
            event_id!("$flow:example.org").to_owned(),
        ));
        let event: AnyMessageLikeEvent = EventFactory::new()
            .room(room_id!("!test:localhost"))
            .sender(bob_id())
            .event(content)
            .event_id(event_id!("$done"))
            .server_ts(MilliSecondsSinceUnixEpoch::now())
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap();
        machine.receive_any_event(&event).await.unwrap();
        assert!(!alice_sas.is_done());
        assert!(!request.is_done());

        // Bob's own done ends it.
        let event = wrap_any_to_device_content(bob_id(), bob_done.expect("Bob's done"));
        machine.receive_any_event(&event).await.unwrap();
        assert!(alice_sas.is_done());
        assert!(request.is_done());
    }

    /// Changed for Dirac: a comparison whose result cannot be stored, because
    /// the device compared changed its keys meanwhile, is cancelled and never
    /// shown as done.
    #[async_test]
    async fn test_refused_result_cancels_instead_of_finishing() {
        let (machine, bob_store) = verification_machine().await;
        let (request, alice_sas, bob_sas) = compare_with_bob(&machine, &bob_store, "FLOW_ID").await;

        // Bob's device comes back with other keys while they compare.
        let other_keys = Account::with_device_id(bob_id(), bob_device_id());
        let changes = Changes {
            devices: DeviceChanges {
                changed: vec![DeviceData::from_account(&other_keys)],
                ..Default::default()
            },
            ..Default::default()
        };
        machine.store.inner.save_changes(changes).await.unwrap();

        confirm_with_bob(&machine, &alice_sas, &bob_sas).await;
        assert!(!alice_sas.is_done());
        assert_matches!(alice_sas.state(), SasState::Cancelled(_));
        assert!(!request.is_done());
    }

    /// Changed for Dirac: the write of a comparison's result fails. The
    /// comparison and its request end with one cancel that says so, sent to
    /// Bob; nothing is marked as verified, now or once the store is opened
    /// again, no signature or done goes out after the MACs matched, and
    /// Bob's done coming again does not finish it. The control, whose write
    /// succeeds, is done and stored.
    ///
    /// The done sent when Bob's MAC matched comes before the write, as the
    /// protocol orders it: it says the MACs matched.
    #[async_test]
    async fn test_a_result_that_cannot_be_stored_cancels_the_verification() {
        use std::sync::atomic::Ordering;

        use crate::{
            types::requests::AnyOutgoingRequest,
            verification::{
                failing_store::FailingStore, store_failed_code, tests::setup_stores_over,
            },
        };

        for fail in [true, false] {
            let memory = Arc::new(MemoryStore::new());
            let (store, switch) = FailingStore::new(memory.clone());
            let (_, store, _, bob_store) = setup_stores_over(memory.clone(), store).await;
            let machine = VerificationMachine {
                store,
                verifications: VerificationCache::new(),
                requests: Default::default(),
                awaiting_keys: Default::default(),
                incoming: tokio::sync::broadcast::Sender::new(super::INCOMING_CAPACITY),
            };
            let (request, alice_sas, bob_sas) =
                compare_with_bob(&machine, &bob_store, "FLOW_ID").await;
            switch.store(fail, Ordering::SeqCst);

            for r in alice_sas.confirm().await.unwrap().0 {
                let content = OutgoingContent::try_from(r).unwrap();
                bob_sas
                    .receive_any_event(alice_id(), &MacContent::try_from(&content).unwrap().into());
            }
            let mut from_bob = Vec::new();
            for r in bob_sas.confirm().await.unwrap().0 {
                let event = wrap_any_to_device_content(bob_id(), r.try_into().unwrap());
                if from_bob.is_empty() {
                    // Bob's MAC: Alice's done, before anything is written.
                    machine.receive_any_event(&event).await.unwrap();
                    let sent = sent_by(&machine);
                    assert!(sent.iter().all(|c| DoneContent::try_from(c).is_ok()), "{sent:?}");
                    assert!(!alice_sas.is_done() && !alice_sas.is_cancelled());
                } else {
                    machine.receive_any_event(&event).await.unwrap();
                }
                from_bob.push(event);
            }
            assert_eq!(from_bob.len(), 2, "Bob's MAC and done");
            let sent = machine.verifications.outgoing_requests();
            let signatures = sent
                .iter()
                .filter(|r| matches!(r.request(), AnyOutgoingRequest::SignatureUpload(_)));
            let sent: Vec<_> =
                sent.iter().filter_map(|r| OutgoingContent::try_from(r.clone()).ok()).collect();
            let cancels: Vec<_> =
                sent.iter().filter_map(|c| CancelContent::try_from(c).ok()).collect();
            let dones = sent.iter().filter(|c| DoneContent::try_from(*c).is_ok()).count();
            let trusted = |wrapper: Arc<CryptoStoreWrapper>| async move {
                let device = wrapper.get_device(bob_id(), bob_device_id()).await.unwrap();
                device.unwrap().is_locally_trusted()
            };
            let reopened =
                || Arc::new(CryptoStoreWrapper::new(alice_id(), alice_device_id(), memory.clone()));

            if !fail {
                assert!(alice_sas.is_done() && request.is_done());
                assert!(cancels.is_empty(), "{dones} done");
                assert!(trusted(machine.store.inner.clone()).await);
                assert!(trusted(reopened()).await, "stored");
                continue;
            }

            for info in [alice_sas.cancel_info(), request.cancel_info()] {
                let info = info.expect("the comparison and its request are cancelled");
                assert_eq!(info.cancel_code(), &store_failed_code());
                assert!(info.cancelled_by_us());
            }
            assert_eq!(cancels.len(), 1, "one cancel goes to Bob");
            assert_eq!(cancels[0].cancel_code(), &store_failed_code());
            assert_eq!(dones, 0, "no done after the failure");
            assert_eq!(signatures.count(), 0, "no signature");
            assert!(!alice_sas.is_done() && !request.is_done());
            assert!(!trusted(machine.store.inner.clone()).await, "nothing marked");
            assert!(!trusted(reopened()).await, "nothing stored");

            // Bob's MAC and done come again: the failure stays.
            for event in &from_bob {
                machine.receive_any_event(event).await.unwrap();
            }
            assert!(alice_sas.is_cancelled() && !alice_sas.is_done() && !request.is_done());
            assert!(!trusted(reopened()).await, "still nothing stored");
        }
    }

    /// Changed for Dirac: Bob cancels while Alice's comparison reached its
    /// end and its result is being stored. The cancel reaches the request,
    /// which ends the comparison in the same step: storing the result then
    /// finds it cancelled. Once the result is stored, the cancel ends
    /// nothing, the request's method being done.
    #[async_test]
    async fn test_a_cancel_and_the_stored_result_are_decided_in_one_order() {
        use ruma::events::key::verification::cancel::{
            CancelCode, ToDeviceKeyVerificationCancelEventContent,
        };

        for stored_first in [false, true] {
            let (machine, bob_store) = verification_machine().await;
            let (request, alice_sas, bob_sas) =
                compare_with_bob(&machine, &bob_store, "FLOW_ID").await;
            for r in alice_sas.confirm().await.unwrap().0 {
                let content = OutgoingContent::try_from(r).unwrap();
                bob_sas
                    .receive_any_event(alice_id(), &MacContent::try_from(&content).unwrap().into());
            }
            for r in bob_sas.confirm().await.unwrap().0 {
                let content = OutgoingContent::try_from(r).unwrap();
                if let Ok(mac) = MacContent::try_from(&content) {
                    alice_sas.receive_any_event(bob_id(), &mac.into());
                } else if let Ok(done) = DoneContent::try_from(&content) {
                    alice_sas.receive_any_event(bob_id(), &done.into());
                }
            }
            assert!(alice_sas.reached_done() && !alice_sas.is_done(), "reached, not stored");

            let cancel = ToDeviceKeyVerificationCancelEventContent::new(
                "FLOW_ID".into(),
                "Cancelled".to_owned(),
                CancelCode::User,
            );
            let cancel = CancelContent::ToDevice(&cancel);
            if stored_first {
                assert!(alice_sas.mark_as_done().await.unwrap().is_some());
                request.receive_cancel(bob_id(), &cancel);
                assert!(alice_sas.is_done());
                assert!(!request.is_cancelled(), "the method is done");
            } else {
                request.receive_cancel(bob_id(), &cancel);
                assert!(alice_sas.mark_as_done().await.unwrap().is_none());
                assert!(alice_sas.is_cancelled());
                assert!(!alice_sas.cancel_info().unwrap().cancelled_by_us());
                assert!(request.is_cancelled());
            }
        }
    }

    /// Changed for Dirac: whether a cancel or the comparison's result wins is
    /// decided once, before anything is stored. A cancel from either side,
    /// or the user's, while the result is being stored ends nothing: the
    /// request goes on, and the trust is stored. A cancel before that ends
    /// the comparison and its request, and nothing is stored. A result that
    /// is refused leaves the comparison open, for the caller to cancel.
    #[async_test]
    async fn test_a_cancel_while_the_result_is_stored_ends_nothing() {
        use ruma::events::key::verification::cancel::{
            CancelCode, ToDeviceKeyVerificationCancelEventContent,
        };

        let cancel = ToDeviceKeyVerificationCancelEventContent::new(
            "FLOW_ID".into(),
            "Cancelled".to_owned(),
            CancelCode::User,
        );
        let cancel = CancelContent::ToDevice(&cancel);

        for case in ["peer", "user", "request", "refused", "before"] {
            let (machine, bob_store) = verification_machine().await;
            let (request, alice_sas, bob_sas) =
                compare_with_bob(&machine, &bob_store, "FLOW_ID").await;
            for r in alice_sas.confirm().await.unwrap().0 {
                let content = OutgoingContent::try_from(r).unwrap();
                bob_sas
                    .receive_any_event(alice_id(), &MacContent::try_from(&content).unwrap().into());
            }
            for r in bob_sas.confirm().await.unwrap().0 {
                let content = OutgoingContent::try_from(r).unwrap();
                if let Ok(mac) = MacContent::try_from(&content) {
                    alice_sas.receive_any_event(bob_id(), &mac.into());
                } else if let Ok(done) = DoneContent::try_from(&content) {
                    alice_sas.receive_any_event(bob_id(), &done.into());
                }
            }
            assert!(alice_sas.reached_done() && !alice_sas.is_done(), "{case}: reached");
            let trusted = || async {
                machine
                    .store
                    .get_device(bob_id(), bob_device_id())
                    .await
                    .unwrap()
                    .unwrap()
                    .is_locally_trusted()
            };

            if case == "before" {
                request.receive_cancel(bob_id(), &cancel);
                assert!(alice_sas.mark_as_done().await.unwrap().is_none(), "{case}");
                assert!(alice_sas.is_cancelled() && request.is_cancelled(), "{case}");
                assert!(!trusted().await, "{case}: nothing stored");
                continue;
            }

            // The window in which the result is being stored.
            assert!(alice_sas.begin_commit(), "{case}");
            assert!(!alice_sas.begin_commit(), "{case}: decided once");
            match case {
                "peer" => request.receive_cancel(bob_id(), &cancel),
                "user" => assert!(alice_sas.cancel().is_none(), "{case}"),
                "request" | "refused" => assert!(request.cancel().is_none(), "{case}"),
                _ => unreachable!(),
            }
            assert!(!alice_sas.is_cancelled() && !request.is_cancelled(), "{case}: no end");

            if case == "refused" {
                alice_sas.end_commit(false);
                assert!(alice_sas.cancel().is_some(), "{case}: open again");
                assert!(alice_sas.is_cancelled() && request.is_cancelled(), "{case}");
                continue;
            }
            let stored = alice_sas.store_committing().await.unwrap();
            let cancelled = matches!(stored, super::VerificationResult::Cancel(_));
            assert!(!cancelled, "{case}: {stored:?}");
            assert!(alice_sas.is_done() && !request.is_cancelled(), "{case}");
            assert!(trusted().await, "{case}: stored");
            request.receive_cancel(bob_id(), &cancel);
            assert!(alice_sas.is_done() && !request.is_cancelled(), "{case}: after");
        }
    }

    /// Changed for Dirac: a step of the model test of a comparison's end.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum EndStep {
        /// Storing the result begins, and finishes later.
        Begin,
        /// Storing the result finishes, if it began.
        Finish,
        /// Bob cancels; the user here cancels the comparison, or the request.
        PeerCancel,
        UserCancel,
        RequestCancel,
        /// The comparison times out, by the clock alone.
        Expire,
        /// Bob's MAC and done come, which ends the comparison here if it is
        /// still open, or they come again.
        Mac,
    }

    const END_STEPS: [EndStep; 7] = [
        EndStep::Begin,
        EndStep::Finish,
        EndStep::PeerCancel,
        EndStep::UserCancel,
        EndStep::RequestCancel,
        EndStep::Expire,
        EndStep::Mac,
    ];

    /// Changed for Dirac: every sequence of three steps on a comparison whose
    /// user confirmed here, Bob's MAC arriving among them, the storing of its
    /// result split in two around the others. Whatever the order, once storing ends: the trust is stored
    /// if and only if the comparison is done; a done comparison's request is
    /// not cancelled; a cancelled comparison's request is cancelled; and
    /// nothing is sent for the flow after either end.
    #[async_test]
    async fn test_every_order_of_a_comparisons_end_agrees() {
        use ruma::events::key::verification::cancel::{
            CancelCode, ToDeviceKeyVerificationCancelEventContent,
        };

        let cancel = ToDeviceKeyVerificationCancelEventContent::new(
            "FLOW_ID".into(),
            "Cancelled".to_owned(),
            CancelCode::User,
        );
        let cancel = CancelContent::ToDevice(&cancel);

        for a in END_STEPS {
            for b in END_STEPS {
                for c in END_STEPS {
                    let case = format!("{a:?} {b:?} {c:?}");
                    let (machine, bob_store) = verification_machine().await;
                    let (request, alice_sas, bob_sas) =
                        compare_with_bob(&machine, &bob_store, "FLOW_ID").await;
                    for r in alice_sas.confirm().await.unwrap().0 {
                        let content = OutgoingContent::try_from(r).unwrap();
                        bob_sas.receive_any_event(
                            alice_id(),
                            &MacContent::try_from(&content).unwrap().into(),
                        );
                    }
                    let (mut bob_mac, mut bob_done) = (None, None);
                    for r in bob_sas.confirm().await.unwrap().0 {
                        let content = OutgoingContent::try_from(r).unwrap();
                        if MacContent::try_from(&content).is_ok() {
                            bob_mac = Some(content);
                        } else if DoneContent::try_from(&content).is_ok() {
                            bob_done = Some(content);
                        }
                    }
                    let bob_mac = bob_mac.unwrap();
                    assert!(!alice_sas.reached_done(), "{case}: Bob's MAC is still to come");
                    sent_by(&machine);

                    let mut began = false;
                    let mut ended_at = None;
                    for (i, step) in [a, b, c].into_iter().enumerate() {
                        let mut sent: Vec<OutgoingVerificationRequest> = Vec::new();
                        match step {
                            EndStep::Begin => began |= alice_sas.begin_commit(),
                            EndStep::Finish if began => {
                                alice_sas.store_committing().await.unwrap();
                                began = false;
                            }
                            EndStep::Finish => {}
                            EndStep::PeerCancel => request.receive_cancel(bob_id(), &cancel),
                            EndStep::UserCancel => sent.extend(alice_sas.cancel()),
                            EndStep::RequestCancel => sent.extend(request.cancel()),
                            EndStep::Expire => {
                                alice_sas.set_creation_time(
                                    ruma::time::Instant::now()
                                        - std::time::Duration::from_secs(60 * 6),
                                );
                                machine.garbage_collect();
                            }
                            EndStep::Mac => {
                                alice_sas.receive_any_event(
                                    bob_id(),
                                    &MacContent::try_from(&bob_mac).unwrap().into(),
                                );
                                if let Some(done) = &bob_done {
                                    alice_sas.receive_any_event(
                                        bob_id(),
                                        &DoneContent::try_from(done).unwrap().into(),
                                    );
                                }
                            }
                        }
                        let mut sent: Vec<OutgoingContent> =
                            sent.into_iter().map(|r| r.try_into().unwrap()).collect();
                        sent.extend(sent_by(&machine));
                        if let Some(at) = ended_at {
                            assert!(sent.is_empty(), "{case}: step {i} sent {sent:?} after {at}");
                        }
                        if ended_at.is_none() && (alice_sas.is_cancelled() || alice_sas.is_done()) {
                            ended_at = Some(i);
                        }
                    }
                    if began {
                        alice_sas.store_committing().await.unwrap();
                    }

                    let trusted = machine
                        .store
                        .get_device(bob_id(), bob_device_id())
                        .await
                        .unwrap()
                        .unwrap()
                        .is_locally_trusted();
                    assert_eq!(trusted, alice_sas.is_done(), "{case}: trust and done agree");
                    assert!(!(alice_sas.is_done() && alice_sas.is_cancelled()), "{case}: both");
                    if alice_sas.is_done() {
                        assert!(!request.is_cancelled(), "{case}: a done comparison's request");
                    }
                    if alice_sas.is_cancelled() {
                        assert!(request.is_cancelled(), "{case}: a cancelled one's request");
                    }
                }
            }
        }
    }

    /// Ensure that if a duplicate request is added (i.e. matching user and
    /// flow_id) the existing request is not cancelled and the new one is
    /// ignored
    #[async_test]
    async fn test_ignore_identical_verification_request() {
        let (machine, bob_store) = verification_machine().await;

        // Start the first verification request.
        let flow_id = FlowId::ToDevice("TEST_FLOW_ID".into());

        let bob_request = VerificationRequest::new(
            VerificationCache::new(),
            bob_store.clone(),
            flow_id.clone(),
            alice_id(),
            vec![],
            None,
        );

        let request = bob_request.request_to_device();
        let content: OutgoingContent = request.try_into().unwrap();

        machine
            .receive_any_event(&wrap_any_to_device_content(bob_request.own_user_id(), content))
            .await
            .unwrap();

        let first_request =
            machine.get_request(bob_request.own_user_id(), bob_request.flow_id().as_str()).unwrap();

        // We're not yet cancelled.
        assert!(!first_request.is_cancelled());

        // Bob is adding a second request with the same flow_id as before
        let bob_request = VerificationRequest::new(
            VerificationCache::new(),
            bob_store,
            flow_id.clone(),
            alice_id(),
            vec![],
            None,
        );

        let request = bob_request.request_to_device();
        let content: OutgoingContent = request.try_into().unwrap();

        machine
            .receive_any_event(&wrap_any_to_device_content(bob_request.own_user_id(), content))
            .await
            .unwrap();

        let second_request =
            machine.get_request(bob_request.own_user_id(), bob_request.flow_id().as_str()).unwrap();

        // None of the requests are cancelled
        assert!(!first_request.is_cancelled());
        assert!(!second_request.is_cancelled());
    }

    /// Build an in-room verification request sent by Bob and addressed to
    /// `to`.
    fn in_room_request_from_bob(to: &UserId) -> AnyMessageLikeEvent {
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            VerificationRequest::request(bob_id(), bob_device_id(), to, None),
        ));

        EventFactory::new()
            .room(room_id!("!test:localhost"))
            .sender(bob_id())
            .event(content)
            .event_id(event_id!("$request"))
            .server_ts(MilliSecondsSinceUnixEpoch::now())
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap()
    }

    /// Changed for Dirac: a request another device of ours took up is over
    /// here: a new request from the same user is not cancelled with it, and
    /// the next garbage collection drops it, sending nothing.
    #[async_test]
    async fn test_request_answered_elsewhere_is_over() {
        let (machine, bob_store) = verification_machine().await;
        machine.receive_any_event(&in_room_request_from_bob(alice_id())).await.unwrap();
        let first = machine.get_request(bob_id(), "$request").unwrap();
        assert!(first.answered_elsewhere(device_id!("ALICEOTHER")));

        let bob_request = VerificationRequest::new(
            VerificationCache::new(),
            bob_store,
            FlowId::ToDevice("SECOND_FLOW_ID".into()),
            alice_id(),
            vec![],
            None,
        );
        let content: OutgoingContent = bob_request.request_to_device().try_into().unwrap();
        machine.receive_any_event(&wrap_any_to_device_content(bob_id(), content)).await.unwrap();
        let second = machine.get_request(bob_id(), "SECOND_FLOW_ID").unwrap();
        assert!(!second.is_cancelled(), "the new request should not be cancelled");

        assert!(machine.garbage_collect().is_empty());
        assert!(sent_by(&machine).is_empty());
        assert!(machine.get_request(bob_id(), "$request").is_none());
        assert!(machine.get_request(bob_id(), "SECOND_FLOW_ID").is_some());
    }

    /// Changed for Dirac: Bob's in-room request with the given event ID, to
    /// Alice, offering every method.
    fn bob_asks(event_id: &EventId) -> AnyMessageLikeEvent {
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            VerificationRequest::request(bob_id(), bob_device_id(), alice_id(), None),
        ));
        EventFactory::new()
            .room(room_id!("!test:localhost"))
            .sender(bob_id())
            .event(content)
            .event_id(event_id)
            .server_ts(MilliSecondsSinceUnixEpoch::now())
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap()
    }

    /// Changed for Dirac: a request in a room, from one user's device to
    /// another user, sent `ago` ago.
    fn asks_in_room(
        (user_id, device_id): (&UserId, &DeviceId),
        to: &UserId,
        event_id: &EventId,
        ago: Duration,
    ) -> AnyMessageLikeEvent {
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            VerificationRequest::request(user_id, device_id, to, None),
        ));
        EventFactory::new()
            .room(room_id!("!test:localhost"))
            .sender(user_id)
            .event(content)
            .event_id(event_id)
            .server_ts(before(ago))
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap()
    }

    /// Changed for Dirac: a request that a device of Alice's sent to her other
    /// devices `ago` ago.
    fn asks_own_devices(device: &str, flow_id: &str, ago: Duration) -> ToDeviceEvents {
        serde_json::from_value(serde_json::json!({
            "type": "m.key.verification.request",
            "sender": alice_id(),
            "content": {
                "from_device": device,
                "methods": ["m.sas.v1"],
                "timestamp": before(ago),
                "transaction_id": flow_id,
            },
        }))
        .unwrap()
    }

    fn before(ago: Duration) -> MilliSecondsSinceUnixEpoch {
        let now: u64 = MilliSecondsSinceUnixEpoch::now().get().into();
        MilliSecondsSinceUnixEpoch((now - ago.as_millis() as u64).try_into().unwrap())
    }

    /// Changed for Dirac: Alice's machine, which knows two other devices of
    /// hers, one with a smaller ID than this one and one with a larger ID.
    async fn machine_between_two_devices() -> VerificationMachine {
        let (machine, _) = verification_machine().await;
        let new = ["AAAA", "ZZZZ"]
            .map(|id| DeviceData::from_account(&Account::with_device_id(alice_id(), id.into())));
        let changes = Changes {
            devices: DeviceChanges { new: new.to_vec(), ..Default::default() },
            ..Default::default()
        };
        machine.store.inner.save_changes(changes).await.unwrap();
        machine
    }

    /// Changed for Dirac: the flows whose cancel the machine sends.
    fn cancels_of(machine: &VerificationMachine) -> Vec<String> {
        sent_by(machine)
            .iter()
            .map(|content| match CancelContent::try_from(content).expect("only cancels go out") {
                CancelContent::ToDevice(c) => c.transaction_id.to_string(),
                CancelContent::Room(c) => c.relates_to.event_id.to_string(),
            })
            .collect()
    }

    /// Changed for Dirac: this device and another one of the account ask each
    /// other before either heard of the other's request. The request of the
    /// smaller device ID goes on, unanswered as it was, and only the other
    /// one is cancelled, whichever this device knew first.
    #[async_test]
    async fn test_of_two_requests_of_own_devices_that_cross_one_goes_on() {
        for (other, ours_counts) in [("AAAA", false), ("ZZZZ", true)] {
            for ours_first in [true, false] {
                let machine = machine_between_two_devices().await;
                let theirs = asks_own_devices(other, "THEIRS", Duration::from_secs(3));
                if !ours_first {
                    machine.receive_any_event(&theirs).await.unwrap();
                }
                let (ours, _) =
                    machine.request_to_device_verification(alice_id(), vec![other.into()], None);
                if ours_first {
                    machine.receive_any_event(&theirs).await.unwrap();
                }
                let theirs = machine.get_request(alice_id(), "THEIRS").unwrap();
                let (goes_on, given_up) =
                    if ours_counts { (&ours, &theirs) } else { (&theirs, &ours) };
                assert!(!goes_on.is_cancelled(), "{other}, {ours_first}");
                assert!(!goes_on.is_ready(), "nobody accepted it yet");
                assert!(given_up.is_cancelled(), "{other}, {ours_first}");
                assert_eq!(cancels_of(&machine), [given_up.flow_id().as_str()]);
            }
        }
    }

    /// Changed for Dirac: a third device of the account is asked by two that
    /// asked all at the same moment. It comes to the same answer as they do,
    /// and cancels the request that does not count alone, in either order.
    #[async_test]
    async fn test_a_third_device_leaves_the_same_request() {
        for smaller_first in [true, false] {
            let machine = machine_between_two_devices().await;
            let mut asks = [("AAAA", "SMALLER"), ("ZZZZ", "LARGER")];
            if !smaller_first {
                asks.reverse();
            }
            for (device, flow_id) in asks {
                let event = asks_own_devices(device, flow_id, Duration::from_secs(1));
                machine.receive_any_event(&event).await.unwrap();
            }
            assert!(!machine.get_request(alice_id(), "SMALLER").unwrap().is_cancelled());
            assert!(machine.get_request(alice_id(), "LARGER").unwrap().is_cancelled());
            assert_eq!(cancels_of(&machine), ["LARGER"]);
        }
    }

    /// Changed for Dirac: Alice and Bob ask each other in their room at the
    /// same moment. Alice's request counts, by her user ID, for her and for
    /// Bob, though his device has the smaller ID.
    #[async_test]
    async fn test_of_two_requests_in_a_room_that_cross_one_goes_on() {
        assert!(bob_device_id() < alice_device_id());
        let (machine, bob_store) = verification_machine().await;
        let alice = (alice_id(), alice_device_id(), event_id!("$alices"), machine);
        let bob = (bob_id(), bob_device_id(), event_id!("$bobs"), machine_over(bob_store));
        for ((user_id, _, own, machine), (other, device, theirs, _)) in
            [(&alice, &bob), (&bob, &alice)]
        {
            let request = VerificationRequest::new(
                machine.verifications.clone(),
                machine.store.clone(),
                FlowId::InRoom(room_id!("!test:localhost").to_owned(), (*own).to_owned()),
                other,
                vec![],
                None,
            );
            machine.insert_own_request(request);
            let event = asks_in_room((other, device), user_id, theirs, Duration::from_secs(3));
            machine.receive_any_event(&event).await.unwrap();

            assert!(!machine.get_request(other, "$alices").unwrap().is_cancelled(), "{user_id}");
            assert!(machine.get_request(other, "$bobs").unwrap().is_cancelled(), "{user_id}");
            assert_eq!(cancels_of(machine), ["$bobs"], "{user_id}");
        }
    }

    /// Changed for Dirac: requests that did not cross are both cancelled, as
    /// before: one sent long before the other, one that was accepted already,
    /// and two of the same device.
    #[async_test]
    async fn test_requests_that_did_not_cross_are_both_cancelled() {
        // Sent a minute apart.
        let machine = machine_between_two_devices().await;
        let theirs = asks_own_devices("ZZZZ", "THEIRS", Duration::from_secs(60));
        machine.receive_any_event(&theirs).await.unwrap();
        let (ours, _) =
            machine.request_to_device_verification(alice_id(), vec!["ZZZZ".into()], None);
        assert!(ours.is_cancelled());
        assert!(machine.get_request(alice_id(), "THEIRS").unwrap().is_cancelled());

        // Accepted here before the other one came.
        let machine = machine_between_two_devices().await;
        let first = asks_own_devices("AAAA", "FIRST", Duration::from_secs(2));
        machine.receive_any_event(&first).await.unwrap();
        let first = machine.get_request(alice_id(), "FIRST").unwrap();
        assert!(first.accept().is_some());
        let second = asks_own_devices("ZZZZ", "SECOND", Duration::from_secs(1));
        machine.receive_any_event(&second).await.unwrap();
        assert!(first.is_cancelled());
        assert!(machine.get_request(alice_id(), "SECOND").unwrap().is_cancelled());

        // Twice from one device.
        let machine = machine_between_two_devices().await;
        for flow_id in ["FIRST", "SECOND"] {
            let event = asks_own_devices("AAAA", flow_id, Duration::from_secs(1));
            machine.receive_any_event(&event).await.unwrap();
        }
        for flow_id in ["FIRST", "SECOND"] {
            assert!(machine.get_request(alice_id(), flow_id).unwrap().is_cancelled());
        }
    }

    /// Changed for Dirac: a room event of a verification of the request with
    /// the given event ID.
    fn step_of(
        sender: &UserId,
        kind: &str,
        request: &str,
        mut content: serde_json::Value,
    ) -> AnyMessageLikeEvent {
        content["m.relates_to"] =
            serde_json::json!({ "rel_type": "m.reference", "event_id": request });
        serde_json::from_value(serde_json::json!({
            "type": kind,
            "event_id": format!("${}-{}", kind.rsplit('.').next().unwrap(), request.trim_start_matches('$')),
            "room_id": "!test:localhost",
            "sender": sender,
            "origin_server_ts": 1,
            "content": content,
        }))
        .unwrap()
    }

    /// Changed for Dirac: a ready of Alice's device `device` to the request.
    fn ready_from(device: &str, request: &str) -> AnyMessageLikeEvent {
        step_of(
            alice_id(),
            "m.key.verification.ready",
            request,
            serde_json::json!({ "from_device": device, "methods": ["m.sas.v1"] }),
        )
    }

    /// Changed for Dirac: Alice's machine, which knows her other device
    /// `ALICEOTHER`.
    async fn machine_with_another_device() -> (VerificationMachine, VerificationStore) {
        let (machine, bob_store) = verification_machine().await;
        let other = Account::with_device_id(alice_id(), device_id!("ALICEOTHER"));
        let changes = Changes {
            devices: DeviceChanges {
                new: vec![DeviceData::from_account(&other)],
                ..Default::default()
            },
            ..Default::default()
        };
        machine.store.inner.save_changes(changes).await.unwrap();
        (machine, bob_store)
    }

    /// Changed for Dirac: Bob asks, another device of Alice's answers, and
    /// Bob asks again, in that order in the room. The first request ended
    /// here, sending nothing, so the second is not cancelled with it. Asked
    /// twice before the answer, both are cancelled, as always. A ready in
    /// Alice's name that no device of hers is known to have sent, as a
    /// plaintext event the homeserver could make up, or one of a device this
    /// device does not know, ends nothing.
    #[async_test]
    async fn test_own_answers_end_requests_in_the_room_s_order() {
        let (machine, _) = machine_with_another_device().await;
        machine.receive_any_event(&bob_asks(event_id!("$a"))).await.unwrap();
        machine.receive_any_event(&ready_from("ALICEOTHER", "$a")).await.unwrap();
        machine
            .receive_any_event_from(&ready_from("UNKNOWN", "$a"), Some(device_id!("UNKNOWN")))
            .await
            .unwrap();
        let a = machine.get_request(bob_id(), "$a").unwrap();
        assert!(!a.is_cancelled(), "nothing ties the ready to a device of Alice's");

        machine
            .receive_any_event_from(&ready_from("ALICEOTHER", "$a"), Some(device_id!("ALICEOTHER")))
            .await
            .unwrap();
        assert!(a.is_cancelled());
        assert_eq!(
            a.ended_elsewhere(),
            Some(EndedElsewhere {
                device_id: Some(device_id!("ALICEOTHER").to_owned()),
                action: ElsewhereAction::Answered,
            })
        );
        machine.receive_any_event(&bob_asks(event_id!("$b"))).await.unwrap();
        let b = machine.get_request(bob_id(), "$b").unwrap();
        assert!(!b.is_cancelled(), "the request that ended here does not cancel the next");
        assert!(sent_by(&machine).is_empty());

        let (machine, _) = machine_with_another_device().await;
        machine.receive_any_event(&bob_asks(event_id!("$a"))).await.unwrap();
        machine.receive_any_event(&bob_asks(event_id!("$b"))).await.unwrap();
        machine
            .receive_any_event_from(&ready_from("ALICEOTHER", "$a"), Some(device_id!("ALICEOTHER")))
            .await
            .unwrap();
        assert!(machine.get_request(bob_id(), "$a").unwrap().is_cancelled());
        assert!(machine.get_request(bob_id(), "$b").unwrap().is_cancelled());
    }

    /// Changed for Dirac: another device of Alice's answers a request before
    /// the request itself reaches this device, as a request decrypted late
    /// or read back from relations can: the request is not taken in, and
    /// nothing is sent for it.
    #[async_test]
    async fn test_a_request_answered_elsewhere_before_it_came_is_not_taken_in() {
        let (machine, _) = machine_with_another_device().await;
        machine
            .receive_any_event_from(&ready_from("ALICEOTHER", "$a"), Some(device_id!("ALICEOTHER")))
            .await
            .unwrap();
        machine.receive_any_event(&bob_asks(event_id!("$a"))).await.unwrap();

        assert!(machine.get_request(bob_id(), "$a").is_none());
        assert!(sent_by(&machine).is_empty());
    }

    /// Changed for Dirac: Alice asks Bob in a room, and his device answers.
    /// Another device of his that answered too, before it could read that
    /// answer, cancels: its cancel does not end the request, which goes on
    /// with the device that answered. A cancel no device can be tied to, as
    /// upstream, and one of the device that answered, do.
    #[async_test]
    async fn test_another_device_of_the_user_who_answered_ends_nothing() {
        for tied in [true, false] {
            let (machine, _) = verification_machine().await;
            let request = VerificationRequest::new(
                machine.verifications.clone(),
                machine.store.clone(),
                FlowId::InRoom(
                    room_id!("!test:localhost").to_owned(),
                    event_id!("$ours").to_owned(),
                ),
                bob_id(),
                vec![],
                None,
            );
            machine.insert_own_request(request.clone());
            let ready = step_of(
                bob_id(),
                "m.key.verification.ready",
                "$ours",
                serde_json::json!({ "from_device": bob_device_id(), "methods": ["m.sas.v1"] }),
            );
            machine.receive_any_event_from(&ready, Some(bob_device_id())).await.unwrap();
            assert!(request.is_ready());

            let cancel = step_of(
                bob_id(),
                "m.key.verification.cancel",
                "$ours",
                serde_json::json!({ "code": "m.mismatched_sas", "reason": "Mismatched" }),
            );
            machine.receive_any_event_from(&cancel, Some(device_id!("BOBOTHER"))).await.unwrap();
            assert!(request.is_ready(), "another device of Bob's ended the request");

            let from = if tied { Some(bob_device_id()) } else { None };
            machine.receive_any_event_from(&cancel, from).await.unwrap();
            assert!(request.is_cancelled());
        }
    }

    /// Changed for Dirac: this device's own answer comes back in the room
    /// before another device's: Bob takes this one up, and the other answer
    /// is the spare one, which changes nothing. The other way round, the
    /// request ended here, and this device's answer coming back changes
    /// nothing either.
    #[async_test]
    async fn test_our_answer_first_makes_a_later_one_the_spare() {
        let ours = alice_device_id().as_str();
        for ours_first in [true, false] {
            let (machine, _) = machine_with_another_device().await;
            machine.receive_any_event(&bob_asks(event_id!("$a"))).await.unwrap();
            let a = machine.get_request(bob_id(), "$a").unwrap();
            assert!(a.accept().is_some());
            let (first, second) = if ours_first {
                ((ours, alice_device_id()), ("ALICEOTHER", device_id!("ALICEOTHER")))
            } else {
                (("ALICEOTHER", device_id!("ALICEOTHER")), (ours, alice_device_id()))
            };
            for (name, device) in [first, second] {
                machine
                    .receive_any_event_from(&ready_from(name, "$a"), Some(device))
                    .await
                    .unwrap();
            }
            assert_eq!(a.is_cancelled(), !ours_first);
            assert_eq!(a.ended_elsewhere().is_some(), !ours_first);
        }
    }

    /// Changed for Dirac: a step of the model test below.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        /// Another device of Alice's accepts, finishes or cancels, in the room.
        OtherReady,
        OtherDone,
        OtherCancel,
        /// This device's own ready comes back in the room.
        OwnReadyBack,
        /// The user here accepts, starts comparing emoji, shows a code or
        /// scans Bob's.
        Accept,
        Start,
        ShowCode,
        Scan,
        /// Bob cancels, the request times out, keys arrive for a retry.
        RequesterCancel,
        Timeout,
        Retry,
    }

    const STEPS: [Step; 11] = [
        Step::OtherReady,
        Step::OtherDone,
        Step::OtherCancel,
        Step::OwnReadyBack,
        Step::Accept,
        Step::Start,
        Step::ShowCode,
        Step::Scan,
        Step::RequesterCancel,
        Step::Timeout,
        Step::Retry,
    ];

    /// Changed for Dirac: Alice's machine with Bob's request `$a`, accepted
    /// here if `accepted`, and Bob's code once he shows one.
    struct Model {
        machine: VerificationMachine,
        request: VerificationRequest,
        #[cfg_attr(not(feature = "qrcode"), allow(dead_code))]
        bob_code: Option<Vec<u8>>,
    }

    impl Model {
        async fn new(accepted: bool) -> Self {
            let (machine, bob_store) = machine_with_another_device().await;
            machine.receive_any_event(&bob_asks(event_id!("$a"))).await.unwrap();
            let request = machine.get_request(bob_id(), "$a").unwrap();
            #[cfg_attr(not(feature = "qrcode"), allow(unused_mut))]
            let mut bob_code = None;
            if accepted {
                let ready: OutgoingContent = request.accept().unwrap().try_into().unwrap();
                let ready = ReadyContent::try_from(&ready).unwrap();
                let bob = VerificationRequest::new(
                    VerificationCache::new(),
                    bob_store.clone(),
                    FlowId::InRoom(
                        room_id!("!test:localhost").to_owned(),
                        event_id!("$a").to_owned(),
                    ),
                    alice_id(),
                    vec![],
                    None,
                );
                let alice_device =
                    bob_store.get_device(alice_id(), alice_device_id()).await.unwrap().unwrap();
                bob.receive_ready(alice_id(), &ready, alice_device);
                #[cfg(feature = "qrcode")]
                {
                    bob_code =
                        bob.generate_qr_code().await.unwrap().map(|code| code.to_bytes().unwrap());
                }
                sent_by(&machine);
            }
            Self { machine, request, bob_code }
        }

        /// Takes the step, and returns what it sent, or queued to be sent.
        async fn take(&self, step: Step) -> Vec<OutgoingContent> {
            let request = &self.request;
            let other = Some(device_id!("ALICEOTHER"));
            let mut sent: Vec<OutgoingVerificationRequest> = Vec::new();
            match step {
                Step::OtherReady => self
                    .machine
                    .receive_any_event_from(&ready_from("ALICEOTHER", "$a"), other)
                    .await
                    .unwrap(),
                Step::OtherDone => {
                    let done =
                        step_of(alice_id(), "m.key.verification.done", "$a", serde_json::json!({}));
                    self.machine.receive_any_event_from(&done, other).await.unwrap()
                }
                Step::OtherCancel => {
                    let cancel = step_of(
                        alice_id(),
                        "m.key.verification.cancel",
                        "$a",
                        serde_json::json!({ "code": "m.user", "reason": "no" }),
                    );
                    self.machine.receive_any_event_from(&cancel, other).await.unwrap()
                }
                Step::OwnReadyBack => self
                    .machine
                    .receive_any_event_from(
                        &ready_from(alice_device_id().as_str(), "$a"),
                        Some(alice_device_id()),
                    )
                    .await
                    .unwrap(),
                Step::Accept => sent.extend(request.accept()),
                Step::Start => {
                    if let Ok(Some((_, start))) = request.start_sas().await {
                        sent.push(start);
                    }
                }
                Step::ShowCode => {
                    #[cfg(feature = "qrcode")]
                    let _ = request.generate_qr_code().await;
                }
                Step::Scan =>
                {
                    #[cfg(feature = "qrcode")]
                    if let Some(code) = &self.bob_code {
                        let data = matrix_sdk_qrcode::QrVerificationData::from_bytes(code.clone())
                            .unwrap();
                        if let Ok(Some(qr)) = request.scan_qr_code(data).await {
                            sent.extend(qr.reciprocate());
                        }
                    }
                }
                Step::RequesterCancel => {
                    let cancel = step_of(
                        bob_id(),
                        "m.key.verification.cancel",
                        "$a",
                        serde_json::json!({ "code": "m.user", "reason": "no" }),
                    );
                    self.machine.receive_any_event(&cancel).await.unwrap()
                }
                // What a garbage collection does once the request timed out.
                Step::Timeout => sent.extend(request.cancel_with_code(
                    ruma::events::key::verification::cancel::CancelCode::Timeout,
                )),
                Step::Retry => self.machine.retry_requests_awaiting_keys().await.unwrap(),
            }
            let mut sent: Vec<OutgoingContent> =
                sent.into_iter().map(|request| request.try_into().unwrap()).collect();
            sent.extend(sent_by(&self.machine));
            sent
        }

        fn ended(&self) -> bool {
            self.request.is_cancelled() || self.request.is_done()
        }
    }

    /// Changed for Dirac: every pair of steps, in both orders, on a request
    /// unanswered here and on one accepted here, followed by a new request
    /// from Bob. Two things hold whatever the order: nothing is sent for the
    /// request once it ended for this device, and the new request is not
    /// cancelled by the earlier one once that one ended here. One that is
    /// still going on here cancels both, as always.
    #[async_test]
    async fn test_every_pair_of_steps_keeps_the_invariants() {
        for accepted in [false, true] {
            for first in STEPS {
                for second in STEPS {
                    let model = Model::new(accepted).await;
                    let case = format!("accepted: {accepted}, {first:?} then {second:?}");
                    for step in [first, second] {
                        let ended = model.ended();
                        let sent = model.take(step).await;
                        if ended {
                            assert!(
                                sent.is_empty(),
                                "{case}: {step:?} sent {sent:?} after the request ended"
                            );
                        }
                    }

                    let ended = model.ended();
                    model.machine.receive_any_event(&bob_asks(event_id!("$b"))).await.unwrap();
                    let b = model.machine.get_request(bob_id(), "$b").unwrap();
                    if ended {
                        assert!(!b.is_cancelled(), "{case}: the ended request cancelled the next");
                    } else {
                        assert!(b.is_cancelled() && model.ended(), "{case}: both are cancelled");
                    }
                }
            }
        }
    }

    /// Changed for Dirac: the same pairs, each step on its own thread, so
    /// that a step runs between the parts of the other. Both come back, and
    /// a request that ended here does not cancel the next one.
    #[async_test]
    async fn test_every_pair_of_steps_at_once_comes_back() {
        for accepted in [false, true] {
            for first in STEPS {
                for second in STEPS {
                    let model = Arc::new(Model::new(accepted).await);
                    let case = format!("accepted: {accepted}, {first:?} with {second:?}");
                    let (sender, receiver) = std::sync::mpsc::channel();
                    for step in [first, second] {
                        let model = model.clone();
                        let sender = sender.clone();
                        std::thread::spawn(move || {
                            futures_executor::block_on(model.take(step));
                            sender.send(()).unwrap();
                        });
                    }
                    for _ in 0..2 {
                        receiver
                            .recv_timeout(std::time::Duration::from_secs(10))
                            .unwrap_or_else(|_| panic!("{case}: a step did not come back"));
                    }
                    let ended = model.ended();
                    model.machine.receive_any_event(&bob_asks(event_id!("$b"))).await.unwrap();
                    let b = model.machine.get_request(bob_id(), "$b").unwrap();
                    assert!(
                        !ended || !b.is_cancelled(),
                        "{case}: the ended request cancelled the next"
                    );
                }
            }
        }
    }

    /// Changed for Dirac: a cancel sent to our device whose transaction ID is
    /// the event ID of a request in a room doesn't end that request.
    #[async_test]
    async fn test_to_device_cancel_does_not_end_an_in_room_request() {
        let (machine, _) = verification_machine().await;
        machine.receive_any_event(&in_room_request_from_bob(alice_id())).await.unwrap();
        let request = machine.get_request(bob_id(), "$request").unwrap();

        let cancel =
            ruma::events::key::verification::cancel::ToDeviceKeyVerificationCancelEventContent::new(
                "$request".into(),
                "Cancelled".to_owned(),
                ruma::events::key::verification::cancel::CancelCode::User,
            );
        let event = crate::types::events::ToDeviceEvents::KeyVerificationCancel(
            ruma::events::ToDeviceEvent::new(bob_id().to_owned(), cancel),
        );
        machine.receive_any_event(&event).await.unwrap();

        assert!(!request.is_cancelled(), "the in-room request should not be cancelled");
    }

    #[async_test]
    async fn test_in_room_verification_request_for_us() {
        let (machine, _) = verification_machine().await;

        let event = in_room_request_from_bob(alice_id());
        machine.receive_any_event(&event).await.unwrap();

        assert!(machine.get_request(bob_id(), "$request").is_some());
    }

    /// Changed for Dirac: a request taken in says when it was sent, so that
    /// one that arrived late can be told apart from a newer one.
    #[async_test]
    async fn test_a_request_says_when_it_was_sent() {
        let (machine, _) = verification_machine().await;
        let sent = MilliSecondsSinceUnixEpoch(
            (u64::from(MilliSecondsSinceUnixEpoch::now().get()) - 60_000).try_into().unwrap(),
        );
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            VerificationRequest::request(bob_id(), bob_device_id(), alice_id(), None),
        ));
        let event: AnyMessageLikeEvent = EventFactory::new()
            .room(room_id!("!test:localhost"))
            .sender(bob_id())
            .event(content)
            .event_id(event_id!("$request"))
            .server_ts(sent)
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap();

        machine.receive_any_event(&event).await.unwrap();

        let request = machine.get_request(bob_id(), "$request").unwrap();
        assert_eq!(request.sent_at(), Some(sent));
    }

    /// Ensure that an in-room verification request that is addressed to
    /// another user is ignored.
    #[async_test]
    async fn test_ignore_in_room_verification_request_for_other_user() {
        let (machine, _) = verification_machine().await;

        let event = in_room_request_from_bob(user_id!("@carol:example.org"));
        machine.receive_any_event(&event).await.unwrap();

        assert!(machine.get_requests(bob_id()).is_empty());
    }

    /// Changed for Dirac: an in-room request from a device whose keys we
    /// don't have, as in a room just joined, waits for them instead of being
    /// dropped.
    #[async_test]
    async fn test_in_room_request_waits_for_the_keys_of_its_device() {
        let (machine, _) = verification_machine().await;
        let carol = Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            VerificationRequest::request(carol.user_id(), carol.device_id(), alice_id(), None),
        ));
        let event: AnyMessageLikeEvent = EventFactory::new()
            .room(room_id!("!test:localhost"))
            .sender(carol.user_id())
            .event(content)
            .event_id(event_id!("$carol"))
            .server_ts(MilliSecondsSinceUnixEpoch::now())
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap();

        machine.receive_any_event(&event).await.unwrap();
        assert!(machine.get_request(carol.user_id(), "$carol").is_none());
        assert_eq!(
            machine.take_senders_awaiting_keys().into_iter().collect::<Vec<_>>(),
            vec![carol.user_id().to_owned()]
        );
        assert!(machine.take_senders_awaiting_keys().is_empty(), "asked for once");

        // Keys that don't have the device leave it waiting.
        machine.retry_requests_awaiting_keys().await.unwrap();
        assert!(machine.get_request(carol.user_id(), "$carol").is_none());

        let changes = Changes {
            devices: DeviceChanges {
                new: vec![DeviceData::from_account(&carol)],
                ..Default::default()
            },
            ..Default::default()
        };
        machine.store.inner.save_changes(changes).await.unwrap();
        machine.retry_requests_awaiting_keys().await.unwrap();
        assert!(machine.get_request(carol.user_id(), "$carol").is_some());
    }

    /// Changed for Dirac: a request a device of our own sends to this one, with
    /// the given transaction ID.
    fn request_to_our_device(from: &Account, transaction_id: &str) -> ToDeviceEvents {
        serde_json::from_value(serde_json::json!({
            "type": "m.key.verification.request",
            "sender": from.user_id(),
            "content": {
                "from_device": from.device_id(),
                "transaction_id": transaction_id,
                "methods": ["m.sas.v1"],
                "timestamp": MilliSecondsSinceUnixEpoch::now(),
            },
        }))
        .unwrap()
    }

    /// Changed for Dirac: a device of our own that just logged in asks before
    /// we have its keys, as it always has when this device was not syncing
    /// meanwhile. The request waits for them instead of being dropped.
    #[async_test]
    async fn test_a_request_to_our_device_waits_for_the_keys_of_its_device() {
        let (machine, _) = verification_machine().await;
        let new_login = Account::with_device_id(alice_id(), device_id!("NEWLOGIN"));

        machine.receive_any_event(&request_to_our_device(&new_login, "flow")).await.unwrap();
        assert!(machine.get_request(alice_id(), "flow").is_none());
        assert_eq!(
            machine.take_senders_awaiting_keys().into_iter().collect::<Vec<_>>(),
            vec![alice_id().to_owned()]
        );

        know_device(&machine, &new_login).await;
        machine.retry_requests_awaiting_keys().await.unwrap();
        let request = machine.get_request(alice_id(), "flow").unwrap();
        assert!(!request.is_cancelled());
        assert!(!request.we_started());
    }

    /// Changed for Dirac: another user's request to our device does not wait
    /// for keys, and nobody's keys are asked for because of it; nor do many
    /// requests in rooms push out one of a device of ours.
    #[async_test]
    async fn test_a_request_to_our_device_keeps_its_place() {
        let (machine, _) = verification_machine().await;
        let new_login = Account::with_device_id(alice_id(), device_id!("NEWLOGIN"));
        machine.receive_any_event(&request_to_our_device(&new_login, "flow")).await.unwrap();
        machine.take_senders_awaiting_keys();

        for n in 0..40 {
            let carol = Account::with_device_id(
                &UserId::parse(format!("@carol{}:example.org", n % 5)).unwrap(),
                device_id!("CAROL"),
            );
            let asks = request_to_our_device(&carol, &format!("other{n}"));
            machine.receive_any_event(&asks).await.unwrap();
        }
        assert!(machine.take_senders_awaiting_keys().is_empty());
        assert_eq!(machine.awaiting_keys.read().events.len(), 1);

        for n in 0..40 {
            let user = UserId::parse(format!("@carol{}:example.org", n % 5)).unwrap();
            let asks = request_in_room(&user, &format!("$asked{n}"));
            machine.receive_any_event(&asks).await.unwrap();
        }
        assert_eq!(machine.awaiting_keys.read().events.len(), 1 + super::MAX_AWAITING_KEYS);
        let one = user_id!("@one:example.org");
        for n in 0..10 {
            machine.receive_any_event(&request_in_room(one, &format!("$one{n}"))).await.unwrap();
        }
        let of_one =
            machine.awaiting_keys.read().events.iter().filter(|e| e.sender() == one).count();
        assert_eq!(of_one, super::MAX_AWAITING_KEYS_OF_USER);

        know_device(&machine, &new_login).await;
        machine.retry_requests_awaiting_keys().await.unwrap();
        assert!(machine.get_request(alice_id(), "flow").is_some());
    }

    /// Changed for Dirac: a request that is forgotten sends nothing, also not
    /// when it would have timed out.
    #[async_test]
    async fn test_a_forgotten_request_sends_nothing() {
        let (machine, _) = verification_machine().await;
        let new_login = Account::with_device_id(alice_id(), device_id!("NEWLOGIN"));
        know_device(&machine, &new_login).await;
        machine.receive_any_event(&request_to_our_device(&new_login, "flow")).await.unwrap();
        let request = machine.get_request(alice_id(), "flow").unwrap();
        machine.forget_request(&request);
        assert!(machine.get_request(alice_id(), "flow").is_none());
        let long_ago = ruma::time::Instant::now().checked_sub(super::Duration::from_secs(20 * 60));
        request.set_creation_time(long_ago.expect("the machine runs for longer"));
        machine.garbage_collect();
        assert!(machine.outgoing_messages().is_empty());
    }

    fn request_in_room(sender: &UserId, event_id: &str) -> AnyMessageLikeEvent {
        serde_json::from_value(serde_json::json!({
            "type": "m.room.message", "event_id": event_id, "sender": sender,
            "room_id": "!test:localhost",
            "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
            "content": {
                "msgtype": "m.key.verification.request", "body": "Verify?",
                "from_device": "CAROL", "methods": ["m.sas.v1"], "to": alice_id(),
            },
        }))
        .unwrap()
    }

    /// Changed for Dirac: the device that asked gave up, or went on with
    /// another device of ours, before its keys came: the request is not
    /// taken in. One asked again after is.
    #[async_test]
    async fn test_a_request_to_our_device_ended_while_it_waits_for_keys_is_dropped() {
        for code in ["m.user", "m.accepted", "m.timeout"] {
            let (machine, _) = verification_machine().await;
            let new_login = Account::with_device_id(alice_id(), device_id!("NEWLOGIN"));
            machine.receive_any_event(&request_to_our_device(&new_login, "first")).await.unwrap();
            let cancel: ToDeviceEvents = serde_json::from_value(serde_json::json!({
                "type": "m.key.verification.cancel",
                "sender": alice_id(),
                "content": { "transaction_id": "first", "code": code, "reason": "" },
            }))
            .unwrap();
            machine.receive_any_event(&cancel).await.unwrap();
            machine.receive_any_event(&request_to_our_device(&new_login, "second")).await.unwrap();

            know_device(&machine, &new_login).await;
            machine.retry_requests_awaiting_keys().await.unwrap();
            assert!(machine.get_request(alice_id(), "first").is_none(), "{code}");
            let second = machine.get_request(alice_id(), "second").unwrap();
            assert!(!second.is_cancelled(), "{code}");
        }
    }

    /// Changed for Dirac: the keys of the given device arrive.
    async fn know_device(machine: &VerificationMachine, account: &Account) {
        let changes = Changes {
            devices: DeviceChanges {
                new: vec![DeviceData::from_account(account)],
                ..Default::default()
            },
            ..Default::default()
        };
        machine.store.inner.save_changes(changes).await.unwrap();
    }

    /// Changed for Dirac: a cancel or done from the user who asked that comes
    /// while a request waits for the keys of its device ends it: it is not
    /// taken in once they arrive. One in our own name, or from anyone else,
    /// does not.
    #[async_test]
    async fn test_a_request_ended_while_it_waits_for_keys_is_dropped() {
        for (kind, ender, ends) in [
            ("m.key.verification.cancel", user_id!("@carol:example.org"), true),
            ("m.key.verification.done", user_id!("@carol:example.org"), true),
            ("m.key.verification.cancel", alice_id(), false),
            ("m.key.verification.done", alice_id(), false),
            ("m.key.verification.cancel", user_id!("@dave:example.org"), false),
        ] {
            let (machine, _) = verification_machine().await;
            let carol =
                Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
            let room_id = room_id!("!test:localhost");
            let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
                VerificationRequest::request(carol.user_id(), carol.device_id(), alice_id(), None),
            ));
            let request: AnyMessageLikeEvent = EventFactory::new()
                .room(room_id)
                .sender(carol.user_id())
                .event(content)
                .event_id(event_id!("$carol"))
                .server_ts(MilliSecondsSinceUnixEpoch::now())
                .into_raw::<AnyMessageLikeEvent>()
                .deserialize()
                .unwrap();
            machine.receive_any_event(&request).await.unwrap();

            let mut content = serde_json::json!({
                "m.relates_to": { "rel_type": "m.reference", "event_id": "$carol" },
            });
            if kind.ends_with("cancel") {
                content["code"] = "m.user".into();
                content["reason"] = "no".into();
            }
            let end: AnyMessageLikeEvent = serde_json::from_value(serde_json::json!({
                "type": kind,
                "event_id": "$end",
                "room_id": room_id,
                "sender": ender,
                "origin_server_ts": 1,
                "content": content,
            }))
            .unwrap();
            machine.receive_any_event(&end).await.unwrap();

            let changes = Changes {
                devices: DeviceChanges {
                    new: vec![DeviceData::from_account(&carol)],
                    ..Default::default()
                },
                ..Default::default()
            };
            machine.store.inner.save_changes(changes).await.unwrap();
            machine.retry_requests_awaiting_keys().await.unwrap();
            assert_eq!(
                machine.get_request(carol.user_id(), "$carol").is_none(),
                ends,
                "{kind} from {ender}"
            );
        }
    }

    /// Changed for Dirac: an in-room request from Bob, with the given event
    /// ID, as Alice's machine builds it once it has his device.
    async fn bob_request_in_room(
        machine: &VerificationMachine,
        flow_id: &FlowId,
    ) -> VerificationRequest {
        let content = VerificationRequest::request(bob_id(), bob_device_id(), alice_id(), None);
        let bob_device =
            machine.store.get_device(bob_id(), bob_device_id()).await.unwrap().unwrap();
        #[allow(clippy::needless_borrow)]
        VerificationRequest::from_request(
            machine.verifications.clone(),
            machine.store.clone(),
            bob_id(),
            flow_id.clone(),
            &(&content).into(),
            bob_device,
        )
    }

    /// Changed for Dirac: the end of a request comes after the request passed
    /// the check for it, while the device that sent it is looked up. The
    /// request is not taken in after its end.
    #[async_test]
    async fn test_a_request_ended_while_it_is_taken_in_is_not_admitted() {
        let (machine, _) = verification_machine().await;
        let flow_id = FlowId::InRoom(
            room_id!("!test:localhost").to_owned(),
            event_id!("$request").to_owned(),
        );

        let in_flight = super::InFlight::new(&machine.awaiting_keys, &flow_id, bob_id());
        machine.forget_awaiting(&flow_id, bob_id());
        let request = bob_request_in_room(&machine, &flow_id).await;
        assert!(!machine.admit_unless_ended(request, bob_id()));
        drop(in_flight);
        assert!(machine.get_request(bob_id(), "$request").is_none());
    }

    /// Changed for Dirac: many other ends come while a request is taken in,
    /// after its own end. Its end is kept, and the request is not taken in.
    #[async_test]
    async fn test_the_end_of_a_request_taken_in_is_kept() {
        let (machine, _) = verification_machine().await;
        let room_id = room_id!("!test:localhost");
        let flow_id = FlowId::InRoom(room_id.to_owned(), event_id!("$request").to_owned());

        let _in_flight = super::InFlight::new(&machine.awaiting_keys, &flow_id, bob_id());
        machine.forget_awaiting(&flow_id, bob_id());
        for i in 0..super::MAX_ENDED + 8 {
            let other = ruma::OwnedEventId::try_from(format!("$other{i}")).unwrap();
            machine.forget_awaiting(&FlowId::InRoom(room_id.to_owned(), other), bob_id());
        }
        assert!(machine.ended_while_away(&flow_id, bob_id()));
        let request = bob_request_in_room(&machine, &flow_id).await;
        assert!(!machine.admit_unless_ended(request, bob_id()));
    }

    /// Changed for Dirac: a request a retry took out of the queue when its
    /// end came, which therefore found nothing to drop, is not taken in after
    /// it.
    #[async_test]
    async fn test_a_request_ended_during_its_retry_is_not_taken_in() {
        let (machine, _) = verification_machine().await;
        let carol = Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
        let room_id = room_id!("!test:localhost");
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            VerificationRequest::request(carol.user_id(), carol.device_id(), alice_id(), None),
        ));
        let request: AnyMessageLikeEvent = EventFactory::new()
            .room(room_id)
            .sender(carol.user_id())
            .event(content)
            .event_id(event_id!("$carol"))
            .server_ts(MilliSecondsSinceUnixEpoch::now())
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap();
        machine.receive_any_event(&request).await.unwrap();

        // The retry takes the queue, and the end comes meanwhile.
        let taken = std::mem::take(&mut machine.awaiting_keys.write().events);
        assert_eq!(taken.len(), 1);
        let end: AnyMessageLikeEvent = serde_json::from_value(serde_json::json!({
            "type": "m.key.verification.cancel",
            "event_id": "$end",
            "room_id": room_id,
            "sender": carol.user_id(),
            "origin_server_ts": 1,
            "content": {
                "code": "m.user",
                "reason": "no",
                "m.relates_to": { "rel_type": "m.reference", "event_id": "$carol" },
            },
        }))
        .unwrap();
        machine.receive_any_event(&end).await.unwrap();

        let changes = Changes {
            devices: DeviceChanges {
                new: vec![DeviceData::from_account(&carol)],
                ..Default::default()
            },
            ..Default::default()
        };
        machine.store.inner.save_changes(changes).await.unwrap();
        for event in &taken {
            machine.receive_any_event(event).await.unwrap();
        }
        assert!(machine.get_request(carol.user_id(), "$carol").is_none());
    }

    /// Changed for Dirac: an in-room request from Carol, with the given event
    /// ID, from a device Alice's machine doesn't know yet.
    fn carol_request(carol: &Account, event_id: &EventId) -> AnyMessageLikeEvent {
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            VerificationRequest::request(carol.user_id(), carol.device_id(), alice_id(), None),
        ));
        EventFactory::new()
            .room(room_id!("!test:localhost"))
            .sender(carol.user_id())
            .event(content)
            .event_id(event_id)
            .server_ts(MilliSecondsSinceUnixEpoch::now())
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap()
    }

    /// Changed for Dirac: Carol cancels her in-room request with the given
    /// event ID.
    fn carol_cancel(carol: &Account, request: &str) -> AnyMessageLikeEvent {
        serde_json::from_value(serde_json::json!({
            "type": "m.key.verification.cancel",
            "event_id": format!("$end-of-{}", request.trim_start_matches('$')),
            "room_id": "!test:localhost",
            "sender": carol.user_id(),
            "origin_server_ts": 1,
            "content": {
                "code": "m.user",
                "reason": "no",
                "m.relates_to": { "rel_type": "m.reference", "event_id": request },
            },
        }))
        .unwrap()
    }

    /// Changed for Dirac: a retry takes two requests out of the queue, and
    /// the second one's end comes while the first is taken in, followed by
    /// more ends than are kept. The second request's end is kept from the
    /// moment the retry took it out, and the request is not taken in.
    #[async_test]
    async fn test_the_end_of_a_request_a_retry_took_out_is_kept() {
        let (machine, _) = verification_machine().await;
        let carol = Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
        machine.receive_any_event(&carol_request(&carol, event_id!("$first"))).await.unwrap();
        machine.receive_any_event(&carol_request(&carol, event_id!("$second"))).await.unwrap();

        let mut taken = machine.take_awaiting_keys();
        assert_eq!(taken.left.len(), 2);
        machine.receive_any_event(&carol_cancel(&carol, "$second")).await.unwrap();
        for i in 0..super::MAX_ENDED + 8 {
            machine.receive_any_event(&carol_cancel(&carol, &format!("$other{i}"))).await.unwrap();
        }

        let changes = Changes {
            devices: DeviceChanges {
                new: vec![DeviceData::from_account(&carol)],
                ..Default::default()
            },
            ..Default::default()
        };
        machine.store.inner.save_changes(changes).await.unwrap();
        while let Some(event) = taken.current() {
            machine.receive_any_event(&event).await.unwrap();
            taken.done();
        }
        assert!(machine.get_request(carol.user_id(), "$first").is_some());
        assert!(machine.get_request(carol.user_id(), "$second").is_none());
    }

    /// Changed for Dirac: a retry takes a request out of the queue, its end
    /// comes while the retry looks for the device that sent it, which is
    /// still unknown. The request is not set aside again.
    #[async_test]
    async fn test_a_request_ended_during_its_retry_is_not_set_aside_again() {
        let (machine, _) = verification_machine().await;
        let carol = Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
        machine.receive_any_event(&carol_request(&carol, event_id!("$carol"))).await.unwrap();

        let mut taken = machine.take_awaiting_keys();
        assert_eq!(taken.left.len(), 1);
        machine.receive_any_event(&carol_cancel(&carol, "$carol")).await.unwrap();
        // What the retry does once it found no device.
        while let Some(event) = taken.current() {
            machine.await_keys(&event);
            taken.done();
        }
        assert!(machine.awaiting_keys.read().events.is_empty());
    }

    /// Changed for Dirac: a retry stops after the first of three requests,
    /// as an error does, while the third one ended. The second one is set
    /// aside again, protected until then, and the third one is not.
    #[async_test]
    async fn test_a_retry_that_stops_puts_back_what_it_did_not_take_in() {
        let (machine, _) = verification_machine().await;
        let carol = Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
        for request in [event_id!("$first"), event_id!("$second"), event_id!("$third")] {
            machine.receive_any_event(&carol_request(&carol, request)).await.unwrap();
        }

        let mut taken = machine.take_awaiting_keys();
        assert!(machine.awaiting_keys.read().events.is_empty());
        machine.receive_any_event(&carol_cancel(&carol, "$third")).await.unwrap();
        let first = taken.current().unwrap();
        machine.await_keys(&first);
        taken.done();
        // More ends than are kept: the third one's is kept all the same.
        for i in 0..super::MAX_ENDED + 8 {
            machine.receive_any_event(&carol_cancel(&carol, &format!("$other{i}"))).await.unwrap();
        }
        drop(taken);

        let awaiting = machine.awaiting_keys.read();
        let left: Vec<_> =
            awaiting.events.iter().filter_map(|event| event.flow_id()).map(|id| id.as_str().to_owned()).collect();
        assert_eq!(left, vec!["$first".to_owned(), "$second".to_owned()]);
        assert!(awaiting.in_flight.is_empty(), "the protections end once put back");
    }

    /// Changed for Dirac: a request from another sender set aside while a
    /// retry runs still has its sender's keys asked for once the retry is
    /// done; one retried and set aside again does not.
    #[async_test]
    async fn test_a_retry_leaves_the_keys_of_a_new_sender_to_be_asked_for() {
        let (machine, _) = verification_machine().await;
        let carol = Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
        let dave = Account::with_device_id(user_id!("@dave:example.org"), device_id!("DAVE"));
        machine.receive_any_event(&carol_request(&carol, event_id!("$carol"))).await.unwrap();
        assert_eq!(machine.take_senders_awaiting_keys().len(), 1);

        let mut taken = machine.take_awaiting_keys();
        machine.receive_any_event(&carol_request(&dave, event_id!("$dave"))).await.unwrap();
        let carols = taken.current().unwrap();
        machine.receive_any_event(&carols).await.unwrap();
        taken.done();
        taken.finish();

        assert_eq!(
            machine.take_senders_awaiting_keys().into_iter().collect::<Vec<_>>(),
            vec![dave.user_id().to_owned()]
        );
        let awaiting = machine.awaiting_keys.read();
        let left: Vec<_> =
            awaiting.events.iter().filter_map(|event| event.flow_id()).map(|id| id.as_str().to_owned()).collect();
        assert_eq!(left, vec!["$dave".to_owned(), "$carol".to_owned()]);
    }

    /// Changed for Dirac: a retry that runs before the keys of a sender
    /// were asked for leaves them to be asked for, also when it sets the
    /// sender's request aside again.
    #[async_test]
    async fn test_a_retry_before_the_keys_were_asked_for_leaves_them_to_be() {
        let (machine, _) = verification_machine().await;
        let carol = Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
        machine.receive_any_event(&carol_request(&carol, event_id!("$carol"))).await.unwrap();

        machine.retry_requests_awaiting_keys().await.unwrap();

        assert_eq!(
            machine.take_senders_awaiting_keys().into_iter().collect::<Vec<_>>(),
            vec![carol.user_id().to_owned()]
        );
        assert_eq!(machine.awaiting_keys.read().events.len(), 1);
    }

    // Changed for Dirac: a request taken in late is announced, so that the
    // user is asked about it.
    #[async_test]
    async fn test_a_request_is_announced_once_when_it_is_taken_in() {
        use futures_util::{FutureExt, StreamExt};

        let (machine, _) = verification_machine().await;
        let mut incoming = Box::pin(machine.incoming_requests());
        let carol = Account::with_device_id(user_id!("@carol:example.org"), device_id!("CAROL"));
        let content = RoomMessageEventContent::new(MessageType::VerificationRequest(
            VerificationRequest::request(carol.user_id(), carol.device_id(), alice_id(), None),
        ));
        let event: AnyMessageLikeEvent = EventFactory::new()
            .room(room_id!("!test:localhost"))
            .sender(carol.user_id())
            .event(content)
            .event_id(event_id!("$carol"))
            .server_ts(MilliSecondsSinceUnixEpoch::now())
            .into_raw::<AnyMessageLikeEvent>()
            .deserialize()
            .unwrap();

        // Set aside until the keys of its device arrive: not announced yet.
        machine.receive_any_event(&event).await.unwrap();
        assert!(incoming.next().now_or_never().is_none());

        let changes = Changes {
            devices: DeviceChanges {
                new: vec![DeviceData::from_account(&carol)],
                ..Default::default()
            },
            ..Default::default()
        };
        machine.store.inner.save_changes(changes).await.unwrap();
        machine.retry_requests_awaiting_keys().await.unwrap();
        let announced = incoming.next().now_or_never().flatten().unwrap();
        assert_eq!(announced.flow_id().as_str(), "$carol");
        assert_eq!(announced.other_user(), carol.user_id());

        // The same request again, as a room's history brings it: known.
        machine.receive_any_event(&event).await.unwrap();
        assert!(incoming.next().now_or_never().is_none());
    }
}
