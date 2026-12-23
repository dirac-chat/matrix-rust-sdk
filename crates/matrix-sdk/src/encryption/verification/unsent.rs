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

use std::{collections::BTreeMap, time::Duration};

use matrix_sdk_base::crypto::types::requests::OutgoingVerificationRequest;
use matrix_sdk_common::locks::Mutex as StdMutex;
use ruma::{OwnedUserId, UserId, time::Instant};

use crate::{Client, Result};

/// How long a message is kept: as long as a verification can take. The other
/// side has given up after that.
const KEPT_FOR: Duration = Duration::from_secs(60 * 10);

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

/// The messages not sent yet, by the other user and the flow, in the order
/// they were made, which is the order the other side takes them in.
#[derive(Debug, Default)]
pub(crate) struct Unsent(StdMutex<BTreeMap<(OwnedUserId, String), Vec<Kept>>>);

impl Unsent {
    fn keep(&self, user: &UserId, flow: &str, step: Step, request: OutgoingVerificationRequest) {
        let mut flows = self.0.lock();
        // Those of verifications nobody went on with.
        flows.retain(|_, kept| kept.iter().any(|kept| kept.at.elapsed() < KEPT_FOR));
        flows.entry((user.to_owned(), flow.to_owned())).or_default().push(Kept {
            step,
            request,
            at: Instant::now(),
        });
    }

    fn first(&self, user: &UserId, flow: &str) -> Option<Kept> {
        self.0.lock().get(&(user.to_owned(), flow.to_owned()))?.first().cloned()
    }

    fn forget(&self, user: &UserId, flow: &str, sent: &OutgoingVerificationRequest) {
        let mut flows = self.0.lock();
        let key = (user.to_owned(), flow.to_owned());
        if let Some(kept) = flows.get_mut(&key) {
            kept.retain(|kept| kept.request.request_id() != sent.request_id());
            if kept.is_empty() {
                flows.remove(&key);
            }
        }
    }
}

impl Client {
    /// Keeps `request`, which the verification `flow` with `user` made, until
    /// [`Client::send_unsent_verification()`] sent it.
    pub(super) fn keep_verification(
        &self,
        user: &UserId,
        flow: &str,
        step: Step,
        request: OutgoingVerificationRequest,
    ) {
        self.inner.e2ee.unsent_verifications.keep(user, flow, step, request);
    }

    /// Whether the verification `flow` with `user` has something to send.
    pub(super) fn has_unsent_verification(&self, user: &UserId, flow: &str) -> bool {
        self.inner.e2ee.unsent_verifications.first(user, flow).is_some()
    }

    /// Sends what the verification `flow` with `user` has to send, in order.
    /// One that `of_use` says is of no use any more is dropped. The first
    /// failure is given back; that message and those after it stay.
    pub(super) async fn send_unsent_verification(
        &self,
        user: &UserId,
        flow: &str,
        of_use: impl Fn(Step) -> bool,
    ) -> Result<()> {
        let unsent = &self.inner.e2ee.unsent_verifications;
        while let Some(kept) = unsent.first(user, flow) {
            if kept.at.elapsed() < KEPT_FOR && of_use(kept.step) {
                self.send_verification_request(kept.request.clone()).await?;
            }
            unsent.forget(user, flow, &kept.request);
        }
        Ok(())
    }
}
