// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

//! Changed for Dirac: what this side has to send in a verification, kept
//! until it is sent.
//!
//! Accepting a request, starting or accepting a comparison and confirming it
//! each move the verification on here first, and then send the one message
//! that tells the other side. If that message is lost, nothing makes it
//! again: this side has moved on, and the other one waits for it until it
//! gives up. So it is kept from before it goes out until the homeserver took
//! it, and sent again, by calling the same method again or by
//! [`VerificationRequest::send_unsent()`](super::VerificationRequest::send_unsent).
//! It goes out with the same transaction ID each time: a homeserver that took
//! it, but whose answer was lost, does not pass it on twice.
//!
//! Nothing of it goes out once the verification was cancelled, by whomever and
//! for whatever reason: what was not sent by then is not sent any more, nor is
//! a send gone on with that waits to go out.

use std::{collections::BTreeMap, pin::pin, time::Duration};

use futures_util::StreamExt;
#[cfg(feature = "qrcode")]
use matrix_sdk_base::crypto::QrVerification as BaseQrVerification;
use matrix_sdk_base::{
    RoomState,
    crypto::{
        Sas as BaseSas, SasState, Verification as BaseVerification,
        VerificationRequest as BaseVerificationRequest,
        VerificationRequestState as BaseVerificationRequestState,
        types::requests::OutgoingVerificationRequest,
    },
};
use matrix_sdk_common::locks::Mutex as StdMutex;
use ruma::{OwnedUserId, RoomId, time::Instant};

use crate::{Client, Error, Result, error::WrongRoomState};

/// How long a message is kept: as long as a verification can take. The other
/// side has given up after that.
const KEPT_FOR: Duration = Duration::from_secs(60 * 10);

/// How many verifications messages are kept for at most, those with the oldest
/// ones making room. Each has a handful: an acceptance, a start, an accept, a
/// MAC, a done.
const KEPT_FLOWS: usize = 16;

/// What a kept message does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// It starts a comparison. The other side takes no second start once a
    /// comparison was accepted: it is of use only while nobody answered it.
    Start,
    /// It goes on with the verification, and is of use until that is
    /// cancelled.
    GoOn,
}

#[derive(Clone, Debug)]
struct Kept {
    step: Step,
    request: OutgoingVerificationRequest,
    at: Instant,
}

/// What a message belongs to: the request, or the method it went on with.
pub(crate) enum Of<'a> {
    Request(&'a BaseVerificationRequest),
    Sas(&'a BaseSas),
    #[cfg(feature = "qrcode")]
    Qr(&'a BaseQrVerification),
}

impl Of<'_> {
    fn key(&self) -> Key {
        let (user, flow) = match self {
            Self::Request(request) => (request.other_user(), request.flow_id()),
            Self::Sas(sas) => (sas.other_user_id(), sas.flow_id()),
            #[cfg(feature = "qrcode")]
            Self::Qr(qr) => (qr.other_user_id(), qr.flow_id()),
        };
        (user.to_owned(), flow.as_str().to_owned())
    }

    fn room_id(&self) -> Option<&RoomId> {
        match self {
            Self::Request(request) => request.room_id(),
            Self::Sas(sas) => sas.room_id(),
            #[cfg(feature = "qrcode")]
            Self::Qr(qr) => qr.room_id(),
        }
    }

    /// Whether it was cancelled, with the request or the method alone, or
    /// another device of ours took the request up.
    pub(super) fn is_over(&self) -> bool {
        match self {
            Self::Request(request) => {
                request.is_cancelled()
                    || request.is_passive()
                    || match request.state() {
                        BaseVerificationRequestState::Transitioned { verification, .. } => {
                            verification.is_cancelled()
                        }
                        _ => false,
                    }
            }
            Self::Sas(sas) => sas.is_cancelled(),
            #[cfg(feature = "qrcode")]
            Self::Qr(qr) => qr.is_cancelled(),
        }
    }

    /// Waits until it [is over](Self::is_over).
    async fn over(&self) {
        // Subscribed before it is looked at, so that no change between the
        // two is lost.
        match self {
            Self::Request(request) => self.over_by(request.changes().map(|_| ())).await,
            Self::Sas(sas) => self.over_by(sas.changes().map(|_| ())).await,
            #[cfg(feature = "qrcode")]
            Self::Qr(qr) => self.over_by(qr.changes().map(|_| ())).await,
        }
    }

    async fn over_by(&self, changes: impl futures_core::Stream<Item = ()>) {
        let mut changes = pin!(changes);
        while !self.is_over() {
            if changes.next().await.is_none() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Whether a message is of use still, unless it is over.
    fn takes(&self, step: Step) -> bool {
        let starting = |sas: &BaseSas| matches!(sas.state(), SasState::Created { .. });
        match (step, self) {
            (Step::GoOn, _) => true,
            (Step::Start, Self::Sas(sas)) => starting(sas),
            (Step::Start, Self::Request(request)) => matches!(
                request.state(),
                BaseVerificationRequestState::Transitioned {
                    verification: BaseVerification::SasV1(sas),
                    ..
                } if starting(&sas)
            ),
            #[cfg(feature = "qrcode")]
            (Step::Start, Self::Qr(_)) => false,
        }
    }
}

type Key = (OwnedUserId, String);

/// The messages not sent yet, by the other user and the flow, in the order
/// they were made, which is the order the other side takes them in.
#[derive(Debug, Default)]
pub(crate) struct Unsent(StdMutex<BTreeMap<Key, Vec<Kept>>>);

impl Unsent {
    fn keep(&self, key: Key, step: Step, request: OutgoingVerificationRequest) {
        let mut flows = self.0.lock();
        // Those of verifications nobody went on with.
        flows.retain(|_, kept| kept.iter().any(|kept| kept.at.elapsed() < KEPT_FOR));
        if flows.len() >= KEPT_FLOWS && !flows.contains_key(&key) {
            let oldest = flows
                .iter()
                .min_by_key(|(_, kept)| kept.last().map(|kept| kept.at))
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                flows.remove(&oldest);
            }
        }
        flows.entry(key).or_default().push(Kept { step, request, at: Instant::now() });
    }

    fn first(&self, key: &Key) -> Option<Kept> {
        self.0.lock().get(key)?.first().cloned()
    }

    fn forget(&self, key: &Key, sent: &OutgoingVerificationRequest) {
        let mut flows = self.0.lock();
        if let Some(kept) = flows.get_mut(key) {
            kept.retain(|kept| kept.request.request_id() != sent.request_id());
            if kept.is_empty() {
                flows.remove(key);
            }
        }
    }

    fn forget_all(&self, key: &Key) {
        self.0.lock().remove(key);
    }
}

impl Client {
    /// Keeps `request`, which `of` made, until
    /// [`Client::send_unsent_verification()`] sent it.
    pub(super) fn keep_verification(
        &self,
        of: &Of<'_>,
        step: Step,
        request: OutgoingVerificationRequest,
    ) {
        self.inner.e2ee.unsent_verifications.keep(of.key(), step, request);
    }

    /// Forgets what `of` has to send: it was cancelled, or it only begins. The
    /// homeserver can give a request again that was cancelled here, which is
    /// a new one then, with the same flow ID.
    pub(super) fn forget_verification(&self, of: &Of<'_>) {
        self.inner.e2ee.unsent_verifications.forget_all(&of.key());
    }

    /// Whether `of` has something to send.
    pub(super) fn has_unsent_verification(&self, of: &Of<'_>) -> bool {
        self.inner.e2ee.unsent_verifications.first(&of.key()).is_some()
    }

    /// Fails if `of` goes through a room this account is not in any more, and
    /// forgets what it has to send there.
    pub(super) fn check_verification_room(&self, of: &Of<'_>) -> Result<()> {
        let Some(room_id) = of.room_id() else { return Ok(()) };
        let state = self.get_room(room_id).map_or(RoomState::Left, |room| room.state());
        if state != RoomState::Joined {
            self.forget_verification(of);
            return Err(Error::WrongRoomState(Box::new(WrongRoomState::new("Joined", state))));
        }
        Ok(())
    }

    /// Sends what `of` has to send, in order, and says whether there was
    /// anything. What is of no use any more is dropped. The first failure is
    /// given back; that message and those after it stay.
    ///
    /// Each is sent once: whoever calls this again decides when, in a
    /// browser as elsewhere. Once `of` is over nothing is sent, nor
    /// forgotten: what is kept under its flow ID may be a later one's.
    pub(super) async fn send_unsent_verification(&self, of: &Of<'_>) -> Result<bool> {
        let unsent = &self.inner.e2ee.unsent_verifications;
        let key = of.key();
        let mut any = false;
        while !of.is_over() {
            let Some(kept) = unsent.first(&key) else {
                let Of::Sas(sas) = of else { break };
                // Our done waits for our MAC, which is kept until it is sent.
                match sas.release_done(|| unsent.first(&key).is_none()) {
                    Some(done) => self.keep_verification(of, Step::GoOn, done),
                    None => break,
                }
                continue;
            };
            any = true;
            if kept.at.elapsed() < KEPT_FOR && of.takes(kept.step) {
                self.check_verification_room(of)?;
                let sending = self.send_verification_request_once(kept.request.clone());
                if !Self::unless_over(of, sending).await? {
                    break;
                }
            }
            unsent.forget(&key, &kept.request);
        }
        Ok(any)
    }

    /// Lets `sending` go on until `of` is over, and says whether it was done
    /// by then. A request that waits to go out, or to go out again, is given
    /// up with it.
    pub(crate) async fn unless_over(
        of: &Of<'_>,
        sending: impl Future<Output = Result<()>>,
    ) -> Result<bool> {
        tokio::select! {
            biased;
            () = of.over() => Ok(false),
            sent = sending => sent.map(|()| true),
        }
    }
}

#[cfg(test)]
mod tests {
    use matrix_sdk_base::crypto::types::requests::RoomMessageRequest;
    use ruma::{
        TransactionId, event_id, events::AnyMessageLikeEventContent,
        events::key::verification::done::KeyVerificationDoneEventContent,
        events::relation::Reference, owned_room_id, owned_user_id,
    };

    use super::{KEPT_FLOWS, Step, Unsent};

    /// The verifications whose messages were kept first make room.
    #[test]
    fn test_messages_are_kept_for_so_many_verifications() {
        let unsent = Unsent::default();
        let key = |n: usize| (owned_user_id!("@alice:example.org"), n.to_string());
        for n in 0..KEPT_FLOWS + 3 {
            let done = KeyVerificationDoneEventContent::new(Reference::new(
                event_id!("$asked").to_owned(),
            ));
            let request = RoomMessageRequest {
                room_id: owned_room_id!("!direct:example.org"),
                txn_id: TransactionId::new(),
                content: Box::new(AnyMessageLikeEventContent::KeyVerificationDone(done)),
            };
            unsent.keep(key(n), Step::GoOn, request.into());
        }
        assert_eq!(unsent.0.lock().len(), KEPT_FLOWS);
        assert!(unsent.first(&key(2)).is_none());
        assert!(unsent.first(&key(3)).is_some());
        assert!(unsent.first(&key(KEPT_FLOWS + 2)).is_some());
    }
}
