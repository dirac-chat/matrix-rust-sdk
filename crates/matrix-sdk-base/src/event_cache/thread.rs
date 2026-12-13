// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 The Matrix.org Foundation C.I.C.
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

//! Threads types related to the Event Cache.

use ruma::OwnedEventId;
use serde::{Deserialize, Serialize};

use crate::read_receipts::ReadReceipts;

/// All the information about a thread.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadInfo {
    /// The number of events in the thread.
    ///
    /// This doesn't include:
    /// - the thread root event itself
    /// - events sent by ignored users
    /// - redacted events.
    ///
    /// Thus, it can be zero!
    #[serde(default)] // For backwards compatibility.
    pub number_of_replies: u32,

    /// The ID of the latest event in the thread, if any.
    #[serde(default)] // For backwards compatibility.
    pub latest_event: Option<OwnedEventId>,

    /// Read receipts for the current thread.
    pub read_receipts: ReadReceipts,

    /// Changed for Dirac: whether the stored events of the thread tell of
    /// every stretch of the room a sync skipped, by a gap. A thread stored
    /// before gaps were kept may miss replies without a trace.
    #[serde(default)]
    pub follows_gaps: bool,

    /// Changed for Dirac: the last gap of the room (its token) that the stored
    /// events of the thread account for.
    #[serde(default)]
    pub room_gap: Option<String>,

    /// Changed for Dirac: what the homeserver last counted in the thread, if
    /// that is known.
    #[serde(default)]
    pub counted: Option<CountedReplies>,
}

/// Changed for Dirac: the replies the homeserver counted in a thread, and the
/// latest of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountedReplies {
    /// How many there were.
    pub replies: u32,

    /// The latest one, if it was told.
    pub latest: Option<OwnedEventId>,
}

impl ThreadInfo {
    /// Create a new [`ThreadInfo`].
    pub fn new() -> Self {
        Self {
            number_of_replies: 0,
            latest_event: None,
            read_receipts: ReadReceipts::default(),
            follows_gaps: true,
            room_gap: None,
            counted: None,
        }
    }
}

impl Default for ThreadInfo {
    fn default() -> Self {
        Self::new()
    }
}
