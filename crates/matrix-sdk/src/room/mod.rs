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

//! High-level room API

use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet, HashMap},
    future::{Future, IntoFuture},
    ops::Deref,
    sync::Arc,
    time::Duration,
};

use async_stream::stream;
use eyeball::SharedObservable;
use futures_core::Stream;
use futures_util::{
    StreamExt, future::join_all, stream as futures_stream, stream::FuturesUnordered,
};
use http::StatusCode;
#[cfg(feature = "e2e-encryption")]
pub use identity_status_changes::IdentityStatusChanges;
#[cfg(feature = "experimental-encrypted-state-events")]
use matrix_sdk_base::crypto::types::events::room::encrypted::EncryptedEvent;
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_base::crypto::{
    IdentityStatusChange, RoomIdentityProvider, UserIdentity, types::events::CryptoContextInfo,
};
pub use matrix_sdk_base::store::StoredThreadSubscription;
use matrix_sdk_base::{
    ComposerDraft, DmRoomDefinition, EncryptionState, RoomInfoNotableUpdateReasons,
    RoomMemberships, SendOutsideWasm, StateStoreDataKey, StateStoreDataValue, SyncOutsideWasm,
    deserialized_responses::{
        RawAnySyncOrStrippedState, RawSyncOrStrippedState, SyncOrStrippedState,
    },
    media::{MediaThumbnailSettings, store::IgnoreMediaRetentionPolicy},
    serde_helpers::extract_relation,
    store::{
        StateStoreExt, ThreadSubscriptionStatus,
        redaction_targets::{targets_of_events, targets_of_json},
    },
};
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_base::{crypto::RoomEventDecryptionResult, deserialized_responses::EncryptionInfo};
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_common::BoxFuture;
use matrix_sdk_common::{
    deserialized_responses::TimelineEvent,
    executor::{JoinHandle, spawn},
    timeout::timeout,
};
use mime::Mime;
use reply::Reply;
#[cfg(feature = "unstable-msc4536")]
use ruma::api::FeatureFlag;
#[cfg(feature = "e2e-encryption")]
use ruma::events::AnySyncMessageLikeEvent;
#[cfg(feature = "experimental-encrypted-state-events")]
use ruma::events::AnySyncStateEvent;
#[cfg(feature = "unstable-msc4274")]
use ruma::events::room::message::GalleryItemType;
#[cfg(feature = "e2e-encryption")]
use ruma::events::{
    AnySyncTimelineEvent, SyncMessageLikeEvent, room::encrypted::OriginalSyncRoomEncryptedEvent,
};
use ruma::{
    EventId, Int, MatrixToUri, MatrixUri, MxcUri, OwnedEventId, OwnedRoomId, OwnedServerName,
    OwnedTransactionId, OwnedUserId, RoomId, TransactionId, UInt, UserId,
    api::{
        client::{
            config::{set_global_account_data, set_room_account_data},
            context,
            filter::LazyLoadOptions,
            membership::{
                Invite3pid, ban_user, forget_room, get_member_events,
                invite_user::{
                    self,
                    v3::{InvitationRecipient, InviteUserId},
                },
                kick_user, leave_room, unban_user,
            },
            message::send_message_event,
            read_marker::set_read_marker,
            receipt::create_receipt,
            redact::redact_event,
            retention::get_retention_configuration,
            room::{get_room_event, report_content, report_room},
            state::{get_state_event_for_key, get_state_events, send_state_event},
            tag::{create_tag, delete_tag},
            threads::{get_thread_subscription, subscribe_thread, unsubscribe_thread},
            typing::create_typing_event::{
                self,
                v3::{Typing, TypingInfo},
            },
        },
        error::ErrorKind,
    },
    assign,
    events::{
        AnyMessageLikeEventContent, AnyRoomAccountDataEvent, AnyRoomAccountDataEventContent,
        AnyTimelineEvent, EmptyStateKey, Mentions, MessageLikeEventContent, OriginalSyncStateEvent,
        RedactContent, RedactedStateEventContent, RoomAccountDataEvent,
        RoomAccountDataEventContent, RoomAccountDataEventType, StateEventContent, StateEventType,
        StaticEventContent, StaticStateEventContent, SyncStateEvent,
        beacon::BeaconEventContent,
        beacon_info::BeaconInfoEventContent,
        direct::DirectEventContent,
        marked_unread::MarkedUnreadEventContent,
        receipt::{Receipt, ReceiptThread, ReceiptType},
        relation::RelationType,
        room::{
            ImageInfo, MediaSource, ThumbnailInfo,
            avatar::{self, RoomAvatarEventContent},
            encryption::PossiblyRedactedRoomEncryptionEventContent,
            history_visibility::HistoryVisibility,
            member::{
                MembershipChange, MembershipState, RoomMemberEvent, RoomMemberEventContent,
                SyncRoomMemberEvent,
            },
            message::{
                AudioInfo, AudioMessageEventContent, FileInfo, FileMessageEventContent,
                ImageMessageEventContent, MessageType, RoomMessageEventContent,
                TextMessageEventContent, UnstableAmplitude, UnstableAudioDetailsContentBlock,
                UnstableVoiceContentBlock, VideoInfo, VideoMessageEventContent,
            },
            name::RoomNameEventContent,
            pinned_events::RoomPinnedEventsEventContent,
            power_levels::{
                RoomPowerLevels, RoomPowerLevelsEventContent, RoomPowerLevelsSource, UserPowerLevel,
            },
            retention::RoomRetentionEventContent,
            server_acl::RoomServerAclEventContent,
            topic::RoomTopicEventContent,
        },
        space::{child::SpaceChildEventContent, parent::SpaceParentEventContent},
        tag::{TagInfo, TagName},
        typing::SyncTypingEvent,
    },
    int,
    push::{Action, AnyPushRuleRef, PushConditionRoomCtx, Ruleset},
    serde::Raw,
    time::Instant,
    uint,
};
#[cfg(feature = "experimental-encrypted-state-events")]
use ruma::{
    events::room::encrypted::unstable_state::OriginalSyncStateRoomEncryptedEvent,
    serde::JsonCastable,
};
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::{join, sync::broadcast};
use tracing::{Instrument, debug, error, info, instrument, trace, warn};

use self::futures::{
    SendAttachment, SendMessageLikeEvent, SendRawMessageLikeEvent, SendRawStateEvent,
};
pub use self::{
    member::{RoomMember, RoomMemberRole},
    messages::{
        EventWithContextResponse, IncludeRelations, ListThreadsOptions, Messages, MessagesOptions,
        Relations, RelationsOptions, ThreadRoots,
    },
};
#[cfg(feature = "e2e-encryption")]
use crate::encryption::backups::BackupState;
#[cfg(doc)]
use crate::event_cache::EventCache;
#[cfg(feature = "experimental-encrypted-state-events")]
use crate::room::futures::SendStateEvent;
use crate::{
    BaseRoom, Client, Error, HttpResult, Result, RoomState, TransmissionProgress,
    attachment::{AttachmentConfig, AttachmentInfo, Thumbnail},
    client::{
        Protection, WeakClient,
        absence::{UNTOLD_TIME, Untold, Waits},
    },
    config::RequestConfig,
    error::{BeaconError, RetryKind, WrongRoomState},
    event_handler::{EventHandler, EventHandlerDropGuard, EventHandlerHandle, SyncEvent},
    http_client::LONGEST_LOCKED_WAIT,
    live_locations_observer::LiveLocationsObserver,
    media::{Media, MediaFormat, MediaRequestParameters},
    notification_settings::{IsEncrypted, IsOneToOne, RoomNotificationMode},
    room::{
        knock_requests::{KnockRequest, KnockRequestMemberInfo},
        power_levels::{RoomPowerLevelChanges, RoomPowerLevelsExt},
        privacy_settings::RoomPrivacySettings,
    },
    sync::{RoomUpdate, State},
    utils::{IntoRawMessageLikeEventContent, IntoRawStateEventContent},
};

pub mod edit;
pub mod futures;
pub mod identity_status_changes;
/// Contains code related to requests to join a room.
pub mod knock_requests;
mod member;
mod messages;
pub mod power_levels;
pub mod reply;

pub mod calls;

/// Contains all the functionality for modifying the privacy settings in a room.
pub mod privacy_settings;

#[cfg(feature = "e2e-encryption")]
pub(crate) mod shared_room_history;

/// Changed for Dirac: the homeserver answered a request for one event with
/// another one, or with one of another room.
#[derive(Debug, thiserror::Error)]
#[error("the homeserver answered with another event than the one asked for")]
pub struct MismatchedEventError;

/// Added for Dirac: how many members a list does not name are asked about one
/// by one at most, see `Room::ask_members`.
const UNNAMED_ASKED_ALONE: usize = 50;

/// Added for Dirac: one, and one more for each so many members stored, whom
/// the whole list would have. A homeserver spends about as much on that list
/// as on so many single answers (measured on Synapse; on others the list
/// costs more of them).
const STORED_PER_ASKED_ALONE: usize = 80;

/// Added for Dirac: how many of them at the same time.
const UNNAMED_ASKED_AT_ONCE: usize = 5;

/// Changed for Dirac: how many member list requests of a room may come back
/// behind in a row before the next one waits (see [`MembersRequestWait`]).
const MEMBER_REQUESTS_FREE: u32 = 2;

/// Changed for Dirac: the first wait before a member list request, doubled
/// for each further request that comes back behind.
const MEMBER_REQUEST_FIRST_WAIT: Duration = Duration::from_millis(500);

/// Changed for Dirac: the longest wait before a member list request.
const MEMBER_REQUEST_LONGEST_WAIT: Duration = Duration::from_secs(30);

/// Changed for Dirac: the member list requests of a room that came back
/// behind in a row, whoever asked, and when the next one that is not for a
/// message may go. A room whose members keep changing faster than a list
/// comes (gaps in its timeline, changes of its counts) is asked about ever
/// less often in the background and for the list on screen, never in a loop;
/// one list taken in whole ends the count. A message never waits for it.
#[derive(Debug)]
pub(crate) struct MembersRequestWait {
    misses: u32,
    next: Instant,
}

/// A struct containing methods that are common for Joined, Invited and Left
/// Rooms
#[derive(Debug, Clone)]
pub struct Room {
    inner: BaseRoom,
    pub(crate) client: Client,
}

impl Deref for Room {
    type Target = BaseRoom;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

const TYPING_NOTICE_TIMEOUT: Duration = Duration::from_secs(4);
const TYPING_NOTICE_RESEND_TIMEOUT: Duration = Duration::from_secs(3);

/// A thread subscription, according to the semantics of MSC4306.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadSubscription {
    /// Whether the subscription was made automatically by a client, not by
    /// manual user choice.
    pub automatic: bool,
}

/// Context allowing to compute the push actions for a given event.
#[derive(Debug)]
pub struct PushContext {
    /// The Ruma context used to compute the push actions.
    push_condition_room_ctx: PushConditionRoomCtx,

    /// Push rules for this room, based on the push rules state event, or the
    /// global server default as defined by [`Ruleset::server_default`].
    push_rules: Ruleset,
}

impl PushContext {
    /// Create a new [`PushContext`] from its inner components.
    pub fn new(push_condition_room_ctx: PushConditionRoomCtx, push_rules: Ruleset) -> Self {
        Self { push_condition_room_ctx, push_rules }
    }

    /// Compute the push rules for a given event.
    pub async fn for_event<T>(&self, event: &Raw<T>) -> Vec<Action> {
        self.push_rules.get_actions(event, &self.push_condition_room_ctx).await.to_owned()
    }

    /// Compute the push rules for a given event, with extra logging to help
    /// debugging.
    #[doc(hidden)]
    #[instrument(skip_all)]
    pub async fn traced_for_event<T>(&self, event: &Raw<T>) -> Vec<Action> {
        let rules = self
            .push_rules
            .iter()
            .filter_map(|r| {
                if !r.enabled() {
                    return None;
                }

                let simplified_action = if r.actions().is_empty() { "inhibit" } else { "notify" };

                let conditions = match r {
                    AnyPushRuleRef::Override(r) => {
                        format!("{:?}", r.conditions)
                    }
                    AnyPushRuleRef::Content(r) => format!("content-body-match:{}", r.pattern),
                    AnyPushRuleRef::Room(r) => format!("room-match:{}", r.rule_id),
                    AnyPushRuleRef::Sender(r) => format!("sender-match:{}", r.rule_id),
                    AnyPushRuleRef::Underride(r) => format!("{:?}", r.conditions),
                    _ => "<unknown push rule kind>".to_owned(),
                };

                Some(format!("- {}: {conditions} => {simplified_action}", r.rule_id(),))
            })
            .collect::<Vec<_>>()
            .join("\n");
        trace!("rules:\n\n{rules}\n\n");

        let found = self.push_rules.get_match(event, &self.push_condition_room_ctx).await;

        if let Some(found) = found {
            trace!("rule {} matched", found.rule_id());
            found.actions().to_owned()
        } else {
            trace!("no match");
            Vec::new()
        }
    }
}

macro_rules! make_media_type {
    ($t:ty, $content_type: ident, $filename: ident, $source: ident, $caption: ident, $info: ident, $thumbnail: ident) => {{
        // If caption is set, use it as body, and filename as the file name;
        // otherwise, body is the filename, and the filename is not set.
        // https://github.com/matrix-org/matrix-spec-proposals/blob/main/proposals/2530-body-as-caption.md
        let (body, formatted, filename) = match $caption {
            Some(TextMessageEventContent { body, formatted, .. }) => (body, formatted, Some($filename)),
            None => ($filename, None, None),
        };

        let (thumbnail_source, thumbnail_info) = $thumbnail.unzip();

        match $content_type.type_() {
            mime::IMAGE => {
                let info = assign!($info.map(ImageInfo::from).unwrap_or_default(), {
                    mimetype: Some($content_type.as_ref().to_owned()),
                    thumbnail_source,
                    thumbnail_info
                });
                let content = assign!(ImageMessageEventContent::new(body, $source), {
                    info: Some(Box::new(info)),
                    formatted,
                    filename
                });
                <$t>::Image(content)
            }

            mime::AUDIO => {
                let mut content = assign!(AudioMessageEventContent::new(body, $source), {
                    formatted,
                    filename
                });

                if let Some(AttachmentInfo::Audio(audio_info) | AttachmentInfo::Voice(audio_info)) = &$info &&
                 let Some(duration) = audio_info.duration && let Some(waveform_vec) = &audio_info.waveform {
                    let waveform = waveform_vec
                        .iter()
                        .map(|v| ((*v).clamp(0.0, 1.0) * UnstableAmplitude::MAX as f32) as u16)
                        .map(Into::into)
                        .collect();
                    content.audio =
                        Some(UnstableAudioDetailsContentBlock::new(duration, waveform));
                }

                if matches!($info, Some(AttachmentInfo::Voice(_))) {
                    content.voice = Some(UnstableVoiceContentBlock::new());
                }

                let mut audio_info = $info.map(AudioInfo::from).unwrap_or_default();
                audio_info.mimetype = Some($content_type.as_ref().to_owned());
                let content = content.info(Box::new(audio_info));

                <$t>::Audio(content)
            }

            mime::VIDEO => {
                #[cfg(feature = "unstable-msc4546")]
                let circle = match &$info {
                    Some(AttachmentInfo::Video(video_info)) => video_info.circle,
                    _ => false,
                };
                let info = assign!($info.map(VideoInfo::from).unwrap_or_default(), {
                    mimetype: Some($content_type.as_ref().to_owned()),
                    thumbnail_source,
                    thumbnail_info
                });
                let content = assign!(VideoMessageEventContent::new(body, $source), {
                    info: Some(Box::new(info)),
                    formatted,
                    filename,
                });
                #[cfg(feature = "unstable-msc4546")]
                let content = content.circle(circle);
                <$t>::Video(content)
            }

            _ => {
                let info = assign!($info.map(FileInfo::from).unwrap_or_default(), {
                    mimetype: Some($content_type.as_ref().to_owned()),
                    thumbnail_source,
                    thumbnail_info
                });
                let content = assign!(FileMessageEventContent::new(body, $source), {
                    info: Some(Box::new(info)),
                    formatted,
                    filename,
                });
                <$t>::File(content)
            }
        }
    }};
}

impl Room {
    /// Create a new `Room`
    ///
    /// # Arguments
    ///
    /// - `client` - The client used to make requests.
    /// - `room` - The underlying room.
    pub(crate) fn new(client: Client, room: BaseRoom) -> Self {
        Self { inner: room, client }
    }

    /// Leave this room. If the room was in [`RoomState::Invited`] state, it'll
    /// also be forgotten automatically.
    ///
    /// Only invited and joined rooms can be left.
    #[doc(alias = "reject_invitation")]
    #[instrument(skip_all, fields(room_id = ?self.inner.room_id()))]
    async fn leave_impl(&self) -> (Result<()>, &Room) {
        let state = self.state();
        if state == RoomState::Left {
            return (
                Err(Error::WrongRoomState(Box::new(WrongRoomState::new(
                    "Joined or Invited",
                    state,
                )))),
                self,
            );
        }

        // If the room was in Invited state we should also forget it when
        // declining the invite.
        let should_forget = matches!(self.state(), RoomState::Invited);

        // A sync result that changes the membership while the leave is on its
        // way may be newer than the leave.
        let ticket = self.client.own_membership_ticket();
        let request = leave_room::v3::Request::new(self.inner.room_id().to_owned());
        let response = self.client.send(request).await;

        // The server can return with an error that is acceptable to ignore.
        // Let's find which one.
        if let Err(error) = response {
            #[allow(clippy::collapsible_match)]
            let ignore_error = if let Some(error) = error.client_api_error_kind() {
                match error {
                    // The user is trying to leave a room but doesn't have
                    // permissions to do so. Let's consider the user has left
                    // the room. Changed for Dirac: not an invitation, which
                    // stays when the homeserver refuses its decline.
                    ErrorKind::Forbidden => !should_forget,
                    _ => false,
                }
            } else {
                false
            };

            error!(?error, ignore_error, should_forget, "Failed to leave the room");

            if !ignore_error {
                return (Err(error.into()), self);
            }
        }

        if let Err(e) =
            self.client.base_client().room_left_since(self.room_id(), Some(ticket)).await
        {
            return (Err(e.into()), self);
        }

        // Changed for Dirac: the media of the room's events leave the media
        // store, also on a homeserver whose sync never tells of the leave.
        self.forget_media_of_left_room().await;

        if should_forget {
            trace!("Trying to forget the room");

            if let Err(error) = self.forget().await {
                error!(?error, "Failed to forget the room");
            }
        }

        (Ok(()), self)
    }

    /// Leave this room and all predecessors. If any room was in
    /// [`RoomState::Invited`] state, it'll also be forgotten automatically.
    ///
    /// Only invited and joined rooms can be left. Will return an error if the
    /// current room fails to leave but will only warn if a predecessor fails to
    /// leave.
    pub async fn leave(&self) -> Result<()> {
        let mut rooms: Vec<Room> = vec![self.clone()];
        let mut current_room = self;

        while let Some(predecessor) = current_room.predecessor_room() {
            let maybe_predecessor_room = current_room.client.get_room(&predecessor.room_id);

            if let Some(predecessor_room) = maybe_predecessor_room {
                rooms.push(predecessor_room);
                current_room = rooms.last().expect("Room just pushed so can't be empty");
            } else {
                warn!("Cannot find predecessor room");
                break;
            }
        }

        let batch_size = 5;

        let rooms_futures: Vec<_> = rooms
            .iter()
            .filter_map(|room| match room.state() {
                RoomState::Joined | RoomState::Invited | RoomState::Knocked => {
                    Some(room.leave_impl())
                }
                RoomState::Banned | RoomState::Left => None,
            })
            .collect();

        let mut futures_stream = futures_stream::iter(rooms_futures).buffer_unordered(batch_size);

        let mut maybe_this_room_failed_with: Option<Error> = None;

        while let Some(result) = futures_stream.next().await {
            if let (Err(e), room) = result {
                if room.room_id() == self.room_id() {
                    maybe_this_room_failed_with = Some(e);
                } else {
                    warn!("Failure while attempting to leave predecessor room: {e:?}");
                }
            }
        }

        maybe_this_room_failed_with.map_or(Ok(()), Err)
    }

    /// Join this room.
    ///
    /// Only invited and left rooms can be joined via this method.
    #[doc(alias = "accept_invitation")]
    pub async fn join(&self) -> Result<()> {
        let prev_room_state = self.inner.state();

        if prev_room_state == RoomState::Joined {
            return Err(Error::WrongRoomState(Box::new(WrongRoomState::new(
                "Invited or Left",
                prev_room_state,
            ))));
        }

        self.client.join_room_by_id(self.room_id()).await?;

        Ok(())
    }

    /// Get the inner client saved in this room instance.
    ///
    /// Returns the client this room is part of.
    pub fn client(&self) -> Client {
        self.client.clone()
    }

    /// Get the sync state of this room, i.e. whether it was fully synced with
    /// the server.
    pub fn is_synced(&self) -> bool {
        self.inner.is_state_fully_synced()
    }

    /// Gets the avatar of this room, if set.
    ///
    /// Returns the avatar. If a thumbnail is requested no guarantee on the size
    /// of the image is given.
    ///
    /// # Arguments
    ///
    /// - `format` - The desired format of the avatar.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::Client;
    /// # use matrix_sdk::ruma::room_id;
    /// # use matrix_sdk::media::MediaFormat;
    /// # use url::Url;
    /// # let homeserver = Url::parse("http://example.com").unwrap();
    /// # async {
    /// # let user = "example";
    /// let client = Client::new(homeserver).await.unwrap();
    /// client.matrix_auth().login_username(user, "password").send().await.unwrap();
    /// let room_id = room_id!("!roomid:example.com");
    /// let room = client.get_room(&room_id).unwrap();
    /// if let Some(avatar) = room.avatar(MediaFormat::File).await.unwrap() {
    ///     std::fs::write("avatar.png", avatar);
    /// }
    /// # };
    /// ```
    pub async fn avatar(&self, format: MediaFormat) -> Result<Option<Vec<u8>>> {
        let Some(url) = self.avatar_url() else { return Ok(None) };
        let request = MediaRequestParameters { source: MediaSource::Plain(url.to_owned()), format };
        Ok(Some(self.client.media().get_media_content(&request, true).await?))
    }

    /// Sends a request to `/_matrix/client/r0/rooms/{room_id}/messages` and
    /// returns a `Messages` struct that contains a chunk of room and state
    /// events (`RoomEvent` and `AnyStateEvent`).
    ///
    /// With the encryption feature, messages are decrypted if possible. If
    /// decryption fails for an individual message, that message is returned
    /// undecrypted.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::{Client, room::MessagesOptions};
    /// # use matrix_sdk::ruma::{
    /// #     api::client::filter::RoomEventFilter,
    /// #     room_id,
    /// # };
    /// # use url::Url;
    ///
    /// # let homeserver = Url::parse("http://example.com").unwrap();
    /// # async {
    /// let options =
    ///     MessagesOptions::backward().from("t47429-4392820_219380_26003_2265");
    ///
    /// let mut client = Client::new(homeserver).await.unwrap();
    /// let room = client.get_room(room_id!("!roomid:example.com")).unwrap();
    /// assert!(room.messages(options).await.is_ok());
    /// # };
    /// ```
    #[instrument(skip_all, fields(room_id = ?self.inner.room_id(), ?options))]
    pub async fn messages(&self, options: MessagesOptions) -> Result<Messages> {
        let room_id = self.inner.room_id();
        // Changed for Dirac: see `RequestConfig::costly`. Whoever asks for
        // history asks again when it fails.
        let request_config =
            options.request_config.unwrap_or_else(|| self.client.request_config()).costly();
        let request = options.into_request(room_id);
        // Dirac: the page's redaction targets are kept before it is
        // returned, so before anything filters it or advances a token.
        let replay = self.redaction_replay(&request).await;
        let intent = self.begin_redaction_capture("messages", replay).await?;
        let mut targets = BTreeSet::new();
        let fetched = async {
            let http_response =
                self.client.send(request).with_request_config(request_config).await?;
            let rules = self.redaction_rules();
            for event in &http_response.chunk {
                targets_of_json(event.json(), &rules, &mut targets);
            }
            self.keep_redaction_targets_early(&targets).await?;
            // Changed for Dirac: an encryption event the page holds requires
            // encryption at once (see `Room::observe_encryption_events`).
            self.observe_encryption_events(
                http_response
                    .chunk
                    .iter()
                    .map(|event| event.json())
                    .chain(http_response.state.iter().map(|event| event.json())),
            )
            .await;

            let push_ctx = self.push_context().await?;
            let chunk = join_all(
                http_response
                    .chunk
                    .into_iter()
                    .map(|ev| self.try_decrypt_event(ev, push_ctx.as_ref())),
            )
            .await;
            targets.extend(targets_of_events(&chunk, &rules));
            // Changed for Dirac: what the user took back is not shown.
            let chunk = self.client.send_queue().take_out_of_page(room_id, chunk).await;

            Ok(Messages {
                start: http_response.start,
                end: http_response.end,
                chunk,
                state: http_response.state,
            })
        }
        .await;
        self.finish_redaction_capture(intent, targets).await?;
        fetched
    }

    /// Dirac: a fetch from this room that the SDK does not make itself,
    /// written down as the SDK's own fetches are: an intent before it is
    /// sent, then, in its place and before the response is returned, the
    /// redaction targets `extract` finds in the response. A store error
    /// is an error, and the fetch is not sent when the intent cannot be
    /// written.
    /// `replay` is how the fetch is asked for again
    /// ([`Self::redaction_replay`]).
    pub async fn capture_redaction_targets<T, E>(
        &self,
        operation: &str,
        replay: String,
        fetch: impl Future<Output = std::result::Result<T, E>>,
        extract: impl FnOnce(&T, &ruma::room_version_rules::RedactionRules, &mut BTreeSet<OwnedEventId>),
    ) -> Result<std::result::Result<T, E>> {
        let intent = self.begin_redaction_capture(operation, replay).await?;
        let fetched = fetch.await;
        let mut targets = BTreeSet::new();
        if let Ok(value) = &fetched {
            extract(value, &self.redaction_rules(), &mut targets);
        }
        self.finish_redaction_capture(intent, targets).await?;
        Ok(fetched)
    }

    /// Dirac: the room's rules for what a redaction redacts.
    pub(crate) fn redaction_rules(&self) -> ruma::room_version_rules::RedactionRules {
        self.clone_info().room_version_rules_or_default().redaction
    }

    /// Dirac: writes, before a fetch from this room is sent, that it was,
    /// and how to ask for it again (`replay`, a
    /// [`FetchReplay`](matrix_sdk_base::store::redaction_targets::FetchReplay)).
    /// Nothing of the answer is returned before its targets are kept in the
    /// intent's place. A run that stops before leaves the intent, which
    /// holds its room at the next start until it was asked for again
    /// (`matrix_sdk_base::store::redaction_targets`): the answer may have
    /// been read, and been the only one to tell of a deletion.
    async fn begin_redaction_capture(&self, operation: &str, replay: String) -> Result<u64> {
        Ok(self
            .client
            .base_client()
            .redaction_targets()
            .begin_replayable(self.room_id(), operation, replay)
            .await?)
    }

    /// Dirac: how a fetch of `request` from this room is asked for again
    /// ([`Self::begin_redaction_capture`]): its path and query, as the
    /// request would be sent now; empty where that cannot be told.
    pub async fn redaction_replay<R>(&self, request: &R) -> String
    where
        R: ruma::api::OutgoingRequest + Clone,
        R::Authentication: crate::http_client::SupportedAuthScheme,
        R::PathBuilder: crate::http_client::SupportedPathBuilder,
    {
        use ruma::api::OutgoingRequestExt as _;

        use crate::http_client::{SupportedAuthScheme, SupportedPathBuilder};
        let path = async {
            let input = R::PathBuilder::get_path_builder_input(&self.client, false).await.ok()?;
            let http = request
                .clone()
                .try_into_http_request::<bytes::BytesMut>(
                    "https://replay.invalid",
                    R::Authentication::authentication_input(
                        ruma::api::auth_scheme::SendAccessToken::IfRequired("replay"),
                    ),
                    input,
                )
                .ok()?;
            (http.method() == http::Method::GET)
                .then(|| http.uri().path_and_query().map(|path| path.as_str().to_owned()))
                .flatten()
        }
        .await
        .unwrap_or_default();
        let replay = matrix_sdk_base::store::redaction_targets::FetchReplay {
            path,
            at: ruma::MilliSecondsSinceUnixEpoch::now().get().into(),
        };
        serde_json::to_string(&replay).expect("a replay serializes")
    }

    /// Dirac: writes what a response says was redacted as it came, before
    /// anything else is done with it: before it is decrypted, which can
    /// import or ask for keys that make other events readable, and before
    /// any wait. Its intent stays until the whole response's targets
    /// replace it ([`Self::finish_redaction_capture`]), and nothing of the
    /// response goes on after a failure here.
    pub(crate) async fn keep_redaction_targets_early(
        &self,
        targets: &BTreeSet<OwnedEventId>,
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let mut write = matrix_sdk_base::store::redaction_targets::RedactionTargetsWrite::default();
        write.events.insert(self.room_id().to_owned(), targets.clone());
        Ok(self.client.base_client().redaction_targets().record(write).await?)
    }

    /// Dirac: replaces the intent by the redaction targets the fetch
    /// returned, in one transaction, before it is returned.
    async fn finish_redaction_capture(
        &self,
        intent: u64,
        targets: BTreeSet<OwnedEventId>,
    ) -> Result<()> {
        Ok(self
            .client
            .base_client()
            .redaction_targets()
            .finish(intent, self.room_id(), targets)
            .await?)
    }

    /// Register a handler for events of a specific type, within this room.
    ///
    /// This method works the same way as [`Client::add_event_handler`], except
    /// that the handler will only be called for events within this room. See
    /// that method for more details on event handler functions.
    ///
    /// `room.add_event_handler(hdl)` is equivalent to
    /// `client.add_room_event_handler(room_id, hdl)`. Use whichever one is more
    /// convenient in your use case.
    pub fn add_event_handler<Ev, Ctx, H>(&self, handler: H) -> EventHandlerHandle
    where
        Ev: SyncEvent + DeserializeOwned + Send + 'static,
        H: EventHandler<Ev, Ctx>,
    {
        self.client.add_room_event_handler(self.room_id(), handler)
    }

    /// Subscribe to all updates for this room.
    ///
    /// The returned receiver will receive a new message for each sync response
    /// that contains updates for this room.
    pub fn subscribe_to_updates(&self) -> broadcast::Receiver<RoomUpdate> {
        self.client.subscribe_to_room_updates(self.room_id())
    }

    /// Subscribe to typing notifications for this room.
    ///
    /// The returned receiver will receive a new vector of user IDs for each
    /// sync response that contains 'm.typing' event. The current user ID will
    /// be filtered out.
    pub fn subscribe_to_typing_notifications(
        &self,
    ) -> (EventHandlerDropGuard, broadcast::Receiver<Vec<OwnedUserId>>) {
        let (sender, receiver) = broadcast::channel(16);
        let typing_event_handler_handle = self.client.add_room_event_handler(self.room_id(), {
            let own_user_id = self.own_user_id().to_owned();
            move |event: SyncTypingEvent| async move {
                // Ignore typing notifications from own user.
                let typing_user_ids = event
                    .content
                    .user_ids
                    .into_iter()
                    .filter(|user_id| *user_id != own_user_id)
                    .collect();
                // Ignore the result. It can only fail if there are no
                // listeners.
                let _ = sender.send(typing_user_ids);
            }
        });
        let drop_guard = self.client().event_handler_drop_guard(typing_event_handler_handle);
        (drop_guard, receiver)
    }

    /// Subscribe to the state events of a given type in this room.
    ///
    /// The returned stream yields the full list of state events of that type,
    /// one per state key, as [`get_state_events()`][Self::get_state_events]
    /// would return it: first as it currently is, then after every sync
    /// response that reported state changes of that type for this room.
    ///
    /// Reading the state can fail, in which case the error is yielded and the
    /// stream carries on with the next sync. The stream ends when the
    /// [`Client`] is dropped.
    pub fn subscribe_to_state_events(
        &self,
        event_type: StateEventType,
    ) -> impl Stream<Item = Result<Vec<RawAnySyncOrStrippedState>>> + use<> {
        let room = self.clone();
        let mut room_updates = self.subscribe_to_updates();

        stream! {
            // Emit the current state first. We subscribed to the room updates
            // before reading it, so a change happening in between isn't missed;
            // it may be reported twice instead, which is harmless for a
            // snapshot.
            yield room.get_state_events(event_type.clone()).await;

            loop {
                match room_updates.recv().await {
                    Ok(update) => {
                        if !has_state_events_of_type(&update, &event_type) {
                            continue;
                        }
                    }
                    // Sync responses were missed because they weren't consumed
                    // fast enough; a fresh snapshot catches up on all of them
                    // at once.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }

                yield room.get_state_events(event_type.clone()).await;
            }
        }
    }

    /// Subscribe to updates about users who are in "pin violation" i.e. their
    /// identity has changed and the user has not yet acknowledged this.
    ///
    /// The returned receiver will receive a new vector of
    /// [`IdentityStatusChange`] each time a /keys/query response shows a
    /// changed identity for a member of this room, or a sync shows a change to
    /// the membership of an affected user. (Changes to the current user are not
    /// directly included, but some changes to the current user's identity can
    /// trigger changes to how we see other users' identities, which will be
    /// included.)
    ///
    /// The first item in the stream provides the current state of the room:
    /// each member of the room who is not in "pinned" or "verified" state will
    /// be included (except the current user).
    ///
    /// If the `changed_to` property of an [`IdentityStatusChange`] is set to
    /// `PinViolation` then a warning should be displayed to the user. If it is
    /// set to `Pinned` then no warning should be displayed.
    ///
    /// Note that if a user who is in pin violation leaves the room, a `Pinned`
    /// update is sent, to indicate that the warning should be removed, even
    /// though the user's identity is not necessarily pinned.
    #[cfg(feature = "e2e-encryption")]
    pub async fn subscribe_to_identity_status_changes(
        &self,
    ) -> Result<impl Stream<Item = Vec<IdentityStatusChange>> + use<>> {
        IdentityStatusChanges::create_stream(self.clone()).await
    }

    /// Subscribes to active live location shares in this room.
    ///
    /// Returns a [`LiveLocationsObserver`] that holds the current state and
    /// exposes a stream of incremental [`eyeball_im::VectorDiff`] updates via
    /// [`LiveLocationsObserver::subscribe`].
    ///
    /// Event handlers are active for as long as the returned struct is alive.
    pub async fn live_locations_observer(&self) -> LiveLocationsObserver {
        LiveLocationsObserver::new(self.clone()).await
    }

    /// Returns a wrapping `TimelineEvent` for the input `AnyTimelineEvent`,
    /// decrypted if needs be.
    ///
    /// Only logs from the crypto crate will indicate a failure to decrypt.
    #[cfg(not(feature = "experimental-encrypted-state-events"))]
    #[allow(clippy::unused_async)] // Used only in e2e-encryption.
    async fn try_decrypt_event(
        &self,
        event: Raw<AnyTimelineEvent>,
        push_ctx: Option<&PushContext>,
    ) -> TimelineEvent {
        #[cfg(feature = "e2e-encryption")]
        if let Ok(AnySyncTimelineEvent::MessageLike(AnySyncMessageLikeEvent::RoomEncrypted(
            SyncMessageLikeEvent::Original(_),
        ))) = event.deserialize_as::<AnySyncTimelineEvent>()
            && let Ok(event) = self.decrypt_event(event.cast_ref_unchecked(), push_ctx).await
        {
            return event;
        }

        let mut event = TimelineEvent::from_plaintext(event.cast());
        if let Some(push_ctx) = push_ctx {
            event.set_push_actions(push_ctx.for_event(event.raw()).await);
        }

        event
    }

    /// Returns a wrapping `TimelineEvent` for the input `AnyTimelineEvent`,
    /// decrypted if needs be.
    ///
    /// Only logs from the crypto crate will indicate a failure to decrypt.
    #[cfg(feature = "experimental-encrypted-state-events")]
    #[allow(clippy::unused_async)] // Used only in e2e-encryption.
    async fn try_decrypt_event(
        &self,
        event: Raw<AnyTimelineEvent>,
        push_ctx: Option<&PushContext>,
    ) -> TimelineEvent {
        // If we have either an encrypted message-like or state event, try to
        // decrypt.
        match event.deserialize_as::<AnySyncTimelineEvent>() {
            Ok(AnySyncTimelineEvent::MessageLike(AnySyncMessageLikeEvent::RoomEncrypted(
                SyncMessageLikeEvent::Original(_),
            ))) => {
                if let Ok(event) = self
                    .decrypt_event(
                        event.cast_ref_unchecked::<OriginalSyncRoomEncryptedEvent>(),
                        push_ctx,
                    )
                    .await
                {
                    return event;
                }
            }
            Ok(AnySyncTimelineEvent::State(AnySyncStateEvent::RoomEncrypted(
                SyncStateEvent::Original(_),
            ))) => {
                if let Ok(event) = self
                    .decrypt_event(
                        event.cast_ref_unchecked::<OriginalSyncStateRoomEncryptedEvent>(),
                        push_ctx,
                    )
                    .await
                {
                    return event;
                }
            }
            _ => {}
        }

        let mut event = TimelineEvent::from_plaintext(event.cast());
        if let Some(push_ctx) = push_ctx {
            event.set_push_actions(push_ctx.for_event(event.raw()).await);
        }

        event
    }

    /// Fetch the event with the given `EventId` in this room.
    ///
    /// It uses the given [`RequestConfig`] if provided, or the client's default
    /// one otherwise.
    pub async fn event(
        &self,
        event_id: &EventId,
        request_config: Option<RequestConfig>,
    ) -> Result<TimelineEvent> {
        let request =
            get_room_event::v3::Request::new(self.room_id().to_owned(), event_id.to_owned());

        // Dirac: what the event says was redacted is kept before it is
        // returned.
        let replay = self.redaction_replay(&request).await;
        let intent = self.begin_redaction_capture("event", replay).await?;
        let mut targets = BTreeSet::new();
        let fetched = async {
            let raw_event =
                self.client.send(request).with_request_config(request_config).await?.event;
            // Changed for Dirac: see `MismatchedEventError`.
            self.check_answered_event(raw_event.json(), event_id)?;
            let rules = self.redaction_rules();
            targets_of_json(raw_event.json(), &rules, &mut targets);
            self.keep_redaction_targets_early(&targets).await?;
            // Changed for Dirac: see `Room::observe_encryption_events`.
            self.observe_encryption_events(std::iter::once(raw_event.json())).await;
            let push_ctx = self.push_context().await?;
            let event = self.try_decrypt_event(raw_event, push_ctx.as_ref()).await;
            targets.extend(targets_of_events(std::slice::from_ref(&event), &rules));
            Ok(event)
        }
        .await;
        self.finish_redaction_capture(intent, targets).await?;
        fetched
    }

    /// Changed for Dirac: refuses an event the homeserver answered a request
    /// for `requested` with when it is another event, or names another room,
    /// before anything reads it.
    fn check_answered_event(
        &self,
        event: &serde_json::value::RawValue,
        requested: &EventId,
    ) -> Result<()> {
        #[derive(serde::Deserialize)]
        struct Names<'a> {
            #[serde(borrow)]
            event_id: Option<std::borrow::Cow<'a, str>>,
            #[serde(borrow)]
            room_id: Option<std::borrow::Cow<'a, str>>,
        }
        let names: Names<'_> = serde_json::from_str(event.get())
            .map_err(|_| Error::UnknownError(Box::new(MismatchedEventError)))?;
        if names.event_id.as_deref() != Some(requested.as_str())
            || names.room_id.is_some_and(|room_id| room_id != self.room_id().as_str())
        {
            return Err(Error::UnknownError(Box::new(MismatchedEventError)));
        }
        Ok(())
    }

    /// Try to load the event from the [`EventCache`][crate::event_cache], if
    /// it's enabled, or fetch it from the homeserver.
    ///
    /// When running the request against the homeserver, it uses the given
    /// [`RequestConfig`] if provided, or the client's default one otherwise.
    pub async fn load_or_fetch_event(
        &self,
        event_id: &EventId,
        request_config: Option<RequestConfig>,
    ) -> Result<TimelineEvent> {
        if let Some(event_cache) = self.client.event_cache() {
            match event_cache.room(self.room_id()).await {
                Ok((room_event_cache, _drop_handles)) => {
                    if let Some(event) = room_event_cache.find_event(event_id).await? {
                        return Ok(event);
                    }
                    // Fallthrough: try with a request.
                }
                Err(err) => {
                    debug!("error when getting the event cache: {err}");
                }
            }
        }

        self.event(event_id, request_config).await

        // DO NOT save the event in the Event Cache!
        //
        // 1. This method might not be called by the Event Cache and thus
        //    mustn't interfere with it,
        // 2. Depending on how the event is saved in the Event Cache, it can
        //    create deadlocks (see
        //    https://github.com/matrix-org/matrix-rust-sdk/pull/6629).
        // 3. If the Event Cache calls this method, it is very likely that the
        //    event will be saved permanently in the database later on, so
        //    saving it here is a waste of time and a source of possible bugs.
        //
        // `load_or_fetch_event_with_relations` has the same problem. It has a
        // comment pointing to this comment to avoid duplicated explanations.
    }

    /// Try to load the event and its relations from the
    /// [`EventCache`][crate::event_cache], if it's enabled, or fetch it from
    /// the homeserver.
    ///
    /// You can control which types of related events are retrieved using
    /// `filter`. A `None` value will retrieve any type of related event.
    ///
    /// If the event is found in the event cache, but we can't find any
    /// relations for it there, then we will still attempt to fetch the
    /// relations from the homeserver.
    ///
    /// When running any request against the homeserver, it uses the given
    /// [`RequestConfig`] if provided, or the client's default one otherwise.
    ///
    /// Returns a tuple formed of the event and a vector of its relations (that
    /// can be empty).
    pub async fn load_or_fetch_event_with_relations(
        &self,
        event_id: &EventId,
        filter: Option<Vec<RelationType>>,
        request_config: Option<RequestConfig>,
    ) -> Result<(TimelineEvent, Vec<TimelineEvent>)> {
        let fetch_relations = async || {
            // If there's only a single filter, we can use a more efficient
            // request, specialized on the filter type.
            //
            // Otherwise, we need to get all the relations:
            //
            // - either because no filters implies we fetch all relations,
            // - or because there are multiple filters and we must filter out
            //   manually.
            let include_relations = if let Some(filter) = &filter
                && filter.len() == 1
            {
                IncludeRelations::RelationsOfType(filter[0].clone())
            } else {
                IncludeRelations::AllRelations
            };

            let mut opts = RelationsOptions {
                include_relations,
                recurse: true,
                limit: Some(uint!(256)),
                ..Default::default()
            };

            let mut events = Vec::new();
            loop {
                match self.relations(event_id.to_owned(), opts.clone()).await {
                    Ok(relations) => {
                        if let Some(filter) = filter.as_ref() {
                            // Manually filter out the relation types we're
                            // interested in.
                            events.extend(relations.chunk.into_iter().filter_map(|ev| {
                                let (rel_type, _) = extract_relation(ev.raw())?;
                                filter
                                    .iter()
                                    .any(|ruma_filter| ruma_filter == &rel_type)
                                    .then_some(ev)
                            }));
                        } else {
                            // No filter: include all events from the response.
                            events.extend(relations.chunk);
                        }

                        if let Some(next_from) = relations.next_batch_token {
                            opts.from = Some(next_from);
                        } else {
                            break events;
                        }
                    }

                    Err(err) => {
                        warn!(%event_id, "error when loading relations of pinned event from server: {err}");
                        break events;
                    }
                }
            }
        };

        // First, try to load the event _and_ its relations from the event
        // cache, all at once.
        let room_event_cache = match self.client.event_cache() {
            Some(event_cache) => {
                match event_cache.room(self.room_id()).await {
                    Ok((event_cache, drop_handles)) => {
                        if let Some((event, mut relations)) =
                            event_cache.find_event_with_relations(event_id, filter.clone()).await?
                        {
                            if relations.is_empty() {
                                // The event cache doesn't have any relations
                                // for this
                                // event, try to fetch them from the server
                                // instead.
                                relations = fetch_relations().await;
                            }

                            return Ok((event, relations));
                        }

                        // Otherwise, get the event from the server.
                        Some((event_cache, drop_handles))
                    }

                    Err(err) => {
                        debug!("error when getting the event cache: {err}");
                        // Fallthrough: try with a request.
                        None
                    }
                }
            }

            None => None,
        };

        // Fetch the event from the server. A failure here is fatal, as we must
        // return the target event.
        let event = self.event(event_id, request_config).await?;

        // DO NOT save the event in the Event Cache!
        //
        // To understand why, see the documentation in `load_or_fetch_event`.

        // Try to get the relations from the event cache (if we have one).
        if let Some((event_cache, _drop_handles)) = room_event_cache
            && let Some(relations) =
                event_cache.find_event_relations(event_id, filter.clone()).await.ok()
            && !relations.is_empty()
        {
            return Ok((event, relations));
        }

        // We couldn't find the relations in the event cache; fetch them from
        // the server.
        Ok((event, fetch_relations().await))
    }

    /// Fetch the event with the given `EventId` in this room, using the
    /// `/context` endpoint to get more information.
    pub async fn event_with_context(
        &self,
        event_id: &EventId,
        lazy_load_members: bool,
        context_size: UInt,
        request_config: Option<RequestConfig>,
    ) -> Result<EventWithContextResponse> {
        // Changed for Dirac: see `RequestConfig::costly`.
        let request_config =
            request_config.unwrap_or_else(|| self.client.request_config()).costly();
        let mut request =
            context::get_context::v3::Request::new(self.room_id().to_owned(), event_id.to_owned());

        request.limit = context_size;

        if lazy_load_members {
            request.filter.lazy_load_options =
                LazyLoadOptions::Enabled { include_redundant_members: false };
        }

        // Dirac: what the center and both sides say was redacted is kept
        // before anything is returned.
        let replay = self.redaction_replay(&request).await;
        let intent = self.begin_redaction_capture("context", replay).await?;
        let mut targets = BTreeSet::new();
        let fetched = async {
            let response = self.client.send(request).with_request_config(request_config).await?;
            // Changed for Dirac: see `MismatchedEventError`.
            if let Some(event) = &response.event {
                self.check_answered_event(event.json(), event_id)?;
            }
            let rules = self.redaction_rules();
            for event in
                response.event.iter().chain(&response.events_before).chain(&response.events_after)
            {
                targets_of_json(event.json(), &rules, &mut targets);
            }
            self.keep_redaction_targets_early(&targets).await?;
            // Changed for Dirac: an encryption event the answer holds, also
            // in its state list, requires encryption at once (see
            // `Room::observe_encryption_events`).
            self.observe_encryption_events(
                response
                    .event
                    .iter()
                    .chain(&response.events_before)
                    .chain(&response.events_after)
                    .map(|event| event.json())
                    .chain(response.state.iter().map(|event| event.json())),
            )
            .await;

            let push_ctx = self.push_context().await?;
            let push_ctx = push_ctx.as_ref();
            let target_event = if let Some(event) = response.event {
                Some(self.try_decrypt_event(event, push_ctx).await)
            } else {
                None
            };

            // Note: the joined future will fail if any future failed, but
            // [`Self::try_decrypt_event`] doesn't hard-fail when there's a
            // decryption error, so we should prevent against most bad cases here.
            let (events_before, events_after) = join!(
                join_all(
                    response
                        .events_before
                        .into_iter()
                        .map(|ev| self.try_decrypt_event(ev, push_ctx)),
                ),
                join_all(
                    response
                        .events_after
                        .into_iter()
                        .map(|ev| self.try_decrypt_event(ev, push_ctx)),
                ),
            );
            targets.extend(targets_of_events(target_event.as_slice(), &rules));
            targets.extend(targets_of_events(&events_before, &rules));
            targets.extend(targets_of_events(&events_after, &rules));
            // Changed for Dirac: what the user took back is not shown.
            let queue = self.client.send_queue();
            let room_id = self.room_id();
            let event = queue.take_out_of_page(room_id, target_event.into_iter().collect()).await;
            let events_before = queue.take_out_of_page(room_id, events_before).await;
            let events_after = queue.take_out_of_page(room_id, events_after).await;

            Ok(EventWithContextResponse {
                event: event.into_iter().next(),
                events_before,
                events_after,
                state: response.state,
                prev_batch_token: response.start,
                next_batch_token: response.end,
            })
        }
        .await;
        self.finish_redaction_capture(intent, targets).await?;
        fetched
    }

    /// Changed for Dirac: a long wait the homeserver asks for is waited out
    /// outside of the shared request, which a message may wait for.
    pub(crate) async fn request_members(&self) -> Result<()> {
        let (config, first_sent) = (Self::members_request_config(), Instant::now());
        let until = first_sent + LONGEST_LOCKED_WAIT;
        let http_client = self.client.http_client();
        let mut failures = 0;
        loop {
            let Err(error) = self.request_members_for(None, until).await else { return Ok(()) };
            if !http_client.wait_out(&error, &config, &mut failures, first_sent).await {
                return Err(error);
            }
        }
    }

    fn members_request_config() -> RequestConfig {
        // In some cases it can take longer than 30s to load:
        // https://github.com/element-hq/synapse/issues/16872
        RequestConfig::new().timeout(Duration::from_secs(60)).retry_limit(3).costly()
    }

    /// Changed for Dirac: [`Room::request_members`], for a check of the room
    /// that began at `check.0` with `check.1` requests left: a list it can go
    /// by ends the loading, also one the members were marked missing while
    /// it was on its way, so that a failed request after it does not stop the
    /// check. Waits no longer than `until` ([`RequestConfig::waits_until`]).
    async fn request_members_for(
        &self,
        check: Option<(u64, &std::sync::atomic::AtomicU32)>,
        until: Instant,
    ) -> Result<()> {
        self.client
            .locks()
            .members_request_deduplicated_handler
            .run(self.room_id().to_owned(), async move {
                // Changed for Dirac: a list put together before a later change
                // of the account's own membership is not taken in. A fresh one
                // is asked for then, up to three in all, so that whoever asked
                // gets the room's members: the sync's own news of a join
                // completing meanwhile is such a change. One that the members
                // were marked missing while it was on its way is taken in but
                // not for complete: one more is asked for then, and no more,
                // a room whose members keep changing would never end (see
                // `Room::members_usable_since()` for what a message goes by).
                // A list not taken in because a sync brought a newer member
                // event meanwhile is not asked for again here: a later load
                // decides, see `BaseClient::receive_all_members_since()`.
                for attempt in 0..3 {
                    if let Some((_, budget)) = check
                        && budget
                            .try_update(
                                std::sync::atomic::Ordering::SeqCst,
                                std::sync::atomic::Ordering::SeqCst,
                                |left| left.checked_sub(1),
                            )
                            .is_err()
                    {
                        break;
                    }
                    let ticket = self.client.own_membership_ticket();
                    // Changed for Dirac: member events saved after this are
                    // newer than the list, see
                    // `BaseClient::receive_all_members_since()`.
                    let asked_at = self.inner.state_save_counter();
                    // Changed for Dirac: members marked missing after this
                    // may lack from the list, see the same.
                    let asked_moment = self.inner.members_moment();
                    let (request, response) = self.ask_members(until).await?;

                    // That's a large `Future`. Let's `Box::pin` to reduce its size
                    // on the stack.
                    let taken = Box::pin(self.client.base_client().receive_all_members_since(
                        &self.inner,
                        ticket,
                        asked_at,
                        asked_moment,
                        &request,
                        &response,
                    ))
                    .await?;
                    self.note_member_request(taken);
                    if taken
                        || check.is_some_and(|(since, _)| self.inner.members_usable_since(since))
                        || !(self
                            .client
                            .base_client()
                            .own_membership_changed_since(self.inner.room_id(), ticket)
                            || attempt == 0 && self.inner.members_missing_since(asked_moment))
                    {
                        break;
                    }
                }

                Ok(())
            })
            .await
    }

    /// Added for Dirac: asks the homeserver for the room's members, without
    /// those who left where that will do (see [`BaseRoom::departed_listed`]).
    ///
    /// Such a list says of whoever it no longer names only that they are gone.
    /// The members stored as here that it lacks are asked about one by one, and
    /// their events belong to the answer: who left by whose hand, and by what
    /// name, stays known, and nobody is taken for gone on silence alone. If one
    /// of them has not left, the list lacks someone it had to name, and may
    /// lack others: the whole list is asked for then, as where that costs the
    /// homeserver less than the single answers or an event cannot be read.
    async fn ask_members(
        &self,
        until: Instant,
    ) -> Result<(get_member_events::v3::Request, get_member_events::v3::Response)> {
        let ask = async |request: &get_member_events::v3::Request| {
            self.client
                .send(request.clone())
                .with_request_config(Self::members_request_config().waits_until(until))
                .await
        };
        let mut request = get_member_events::v3::Request::new(self.inner.room_id().to_owned());
        if !self.inner.wants_departed() {
            request.not_membership = Some(MembershipState::Leave);
            let mut response = ask(&request).await?;
            let named: BTreeSet<OwnedUserId> = response
                .chunk
                .iter()
                .filter_map(|event| event.get_field("state_key").ok().flatten())
                .collect();
            let mut unnamed = self.inner.user_ids_not_gone().await?;
            unnamed.retain(|user| !named.contains(user));
            if unnamed.is_empty() {
                return Ok((request, response));
            }
            let whole = self.inner.stored_member_count().await?;
            if unnamed.len() <= (1 + whole / STORED_PER_ASKED_ALONE).min(UNNAMED_ASKED_ALONE) {
                debug!(
                    room_id = ?self.room_id(),
                    ?unnamed,
                    "Asking about members the list does not name"
                );
                let mut asked = std::pin::pin!(
                    futures_stream::iter(unnamed.clone())
                        .map(|user| self.ask_departure(user, until))
                        .buffered(UNNAMED_ASKED_AT_ONCE)
                );
                let mut events = Vec::with_capacity(unnamed.len());
                while let Some(event) = asked.next().await {
                    // A failure ends it as it ends a list: the homeserver may
                    // want a pause. The next attempt asks for the whole list,
                    // which does not hang on this one answer.
                    let event = event.inspect_err(|_| self.inner.want_departed())?;
                    let Some(event) = event else { break };
                    events.push(event);
                }
                if events.len() == unnamed.len() {
                    response.chunk.extend(events);
                    return Ok((request, response));
                }
            }
            request.not_membership = None;
        }
        let response = ask(&request).await?;
        Ok((request, response))
    }

    /// Added for Dirac: the member event of `user_id`, as the homeserver has
    /// it, if it says that they left. `None` too where it does not give it.
    async fn ask_departure(
        &self,
        user_id: OwnedUserId,
        until: Instant,
    ) -> Result<Option<Raw<RoomMemberEvent>>> {
        let mut request = get_state_event_for_key::v3::Request::new(
            self.room_id().to_owned(),
            StateEventType::RoomMember,
            user_id.to_string(),
        );
        request.format = get_state_event_for_key::v3::StateEventFormat::Event;
        let sent = self
            .client
            .send(request)
            .with_request_config(Self::members_request_config().waits_until(until))
            .await;
        let raw: Raw<RoomMemberEvent> = match sent {
            Ok(response) => response.into_event().cast_unchecked(),
            Err(error)
                if error.as_client_api_error().is_some_and(|error| {
                    matches!(error.status_code, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND)
                }) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        let left = raw.deserialize().is_ok_and(|event| {
            *event.state_key() == user_id
                && event.room_id() == self.room_id()
                && *event.membership() == MembershipState::Leave
        });
        Ok(left.then_some(raw))
    }

    /// Added for Dirac: loads the room's member list with those who left, where
    /// that is needed for a view of them.
    pub async fn load_departed(&self) -> Result<()> {
        if !self.are_events_visible() || !self.inner.departed_to_load() {
            return Ok(());
        }
        self.inner.want_departed();
        // One under way may have been asked for without them.
        for _ in 0..2 {
            self.request_members().await?;
            if !self.inner.wants_departed() {
                break;
            }
        }
        Ok(())
    }

    /// Changed for Dirac: asks the homeserver for the member event of one user
    /// and keeps it, where the list is only behind on that one: far less work
    /// for a homeserver than the whole list. Asked once, without retries.
    ///
    /// Returns whether an event came that could be read.
    pub async fn load_member(&self, user_id: &UserId) -> Result<bool> {
        let ticket = self.client.own_membership_ticket();
        let asked_at = self.inner.state_save_counter();
        let mut request = get_state_event_for_key::v3::Request::new(
            self.room_id().to_owned(),
            StateEventType::RoomMember,
            user_id.to_string(),
        );
        request.format = get_state_event_for_key::v3::StateEventFormat::Event;
        let response = self
            .client
            .send(request)
            .with_request_config(RequestConfig::new().disable_retry())
            .await?;
        let event = response.into_event().cast_unchecked();
        Ok(self
            .client
            .base_client()
            .receive_member(&self.inner, user_id, ticket, asked_at, &event)
            .await?)
    }

    /// Changed for Dirac: waits before a member list request of this room
    /// while its last ones came back behind, see [`MembersRequestWait`].
    pub(crate) async fn wait_for_member_request(&self) {
        let wait = self
            .client
            .locks()
            .members_request_waits
            .lock()
            .unwrap()
            .get(self.room_id())
            .filter(|wait| wait.misses >= MEMBER_REQUESTS_FREE)
            .map(|wait| wait.next.saturating_duration_since(Instant::now()));
        if let Some(wait) = wait
            && !wait.is_zero()
        {
            debug!(room_id = ?self.room_id(), ?wait, "Waiting before asking for the member list again");
            matrix_sdk_common::sleep::sleep(wait).await;
        }
    }

    /// Changed for Dirac: counts a member list request of this room that
    /// came back behind, or ends the count with one that was taken in.
    pub(crate) fn note_member_request(&self, taken: bool) {
        let mut waits = self.client.locks().members_request_waits.lock().unwrap();
        if taken {
            waits.remove(self.room_id());
            return;
        }
        let now = Instant::now();
        let wait = waits
            .entry(self.room_id().to_owned())
            .or_insert(MembersRequestWait { misses: 0, next: now });
        wait.misses += 1;
        if wait.misses >= MEMBER_REQUESTS_FREE {
            let doublings = (wait.misses - MEMBER_REQUESTS_FREE).min(8);
            wait.next = now
                + (MEMBER_REQUEST_FIRST_WAIT * 2u32.pow(doublings))
                    .min(MEMBER_REQUEST_LONGEST_WAIT);
        }
    }

    /// Request to update the encryption state for this room.
    ///
    /// It does nothing if the encryption state is already
    /// [`EncryptionState::Encrypted`] or [`EncryptionState::NotEncrypted`].
    pub async fn request_encryption_state(&self) -> Result<()> {
        if !self.inner.encryption_state().is_unknown() {
            return Ok(());
        }

        self.client
            .locks()
            .encryption_state_deduplicated_handler
            .run(self.room_id().to_owned(), self.fetch_encryption_event(None))
            .await
    }

    /// How what is about to be sent to the room goes: encrypted, or in
    /// plaintext. Decided anew for each thing that leaves the device (an
    /// event, a file, a thumbnail).
    ///
    /// Changed for Dirac: a room that must be encrypted (this client created
    /// it encrypted, turned its encryption on, saw it encrypted in any form,
    /// or it replaces a room that must be) never gets plaintext: until its
    /// encryption is usable here this fails with
    /// [`crate::EncryptionHold::Waiting`] (or `Refused`). Any other room is
    /// asked about at once, past every cache; only an answer that its
    /// `m.room.encryption` event is not found lets this one thing go in
    /// plaintext. A failed question fails with
    /// [`crate::EncryptionHold::Checking`]: nothing went out, and asking
    /// again later settles it.
    ///
    /// A homeserver lists a new room once its creator has joined, before the
    /// rest of its initial state: for a room this account created less than
    /// [`ENCRYPTION_SETTLE_TIME`] ago, a "not found" is not taken until that
    /// time is over, while the question is asked again; an answer that it is
    /// encrypted is taken at once. During that time the question is for the
    /// room's whole state, as it is at one moment: what a creation writes
    /// last (an invitation, the name) shows that all of its initial state is
    /// there, and a state that has it and no encryption is taken at once (see
    /// [`Room::encryption_in_state`]). Rooms created by anyone else, and
    /// older ones, are never delayed.
    ///
    /// The caller checks [`Room::check_plain_dispatch`] once more right
    /// before it hands plaintext to the transport.
    pub async fn encryption_state_for_sending(&self) -> Result<SendingEncryption> {
        Ok(self.decide_sending_encryption().await?.0)
    }

    /// Changed for Dirac: [`Room::encryption_state_for_sending`], with what
    /// plaintext it allows is handed over by
    /// ([`Room::plain_dispatch_guard`]).
    pub(crate) async fn decide_sending_encryption(
        &self,
    ) -> Result<(SendingEncryption, crate::http_client::Decided)> {
        // On the heap: the decision's future is large, and it runs deep
        // inside every send.
        Box::pin(self.ask_for_sending_encryption()).await
    }

    async fn ask_for_sending_encryption(
        &self,
    ) -> Result<(SendingEncryption, crate::http_client::Decided)> {
        /// How often the homeserver is asked when each answer is old before
        /// it can be used.
        const ASKED_AT_MOST: usize = 3;

        let mut outdated = 0;
        loop {
            self.ensure_room_joined()?;
            let protection = self.client.room_protection(self.room_id()).await?;
            let decided = self.client.http_client().deciding();
            if protection.required || self.must_be_encrypted().await? {
                return Ok((self.encrypted_or_held(&protection).await?, decided));
            }
            // Of a room this client made a moment ago the state may settle it
            // without asking how old the room is.
            let just_made = Some(self.room_id())
                .filter(|room_id| {
                    !protection.settled && self.client.settle_deadline(room_id).is_none()
                })
                .and_then(|room_id| self.client.creation(room_id))
                .map(|creation| creation.at + ENCRYPTION_SETTLE_TIME)
                .filter(|deadline| Instant::now() < *deadline);
            let deadline = match just_made {
                Some(deadline) => Some(deadline),
                None => self.settle_deadline(&protection).await,
            };
            let predecessors = self.known_predecessors();
            let creation_shown = self.shows_the_end_of_its_creation();
            let asked = Instant::now();
            let young = deadline.is_some_and(|deadline| asked < deadline);
            match self.ask_for_encryption(young).await {
                Ok((EncryptionAnswer::Encrypted, decided)) => {
                    return Ok((self.encrypted_or_held(&protection).await?, decided));
                }
                // A room this one replaces became known while the question
                // was on its way: decided again, with its record read.
                Ok(_) if self.known_predecessors() != predecessors => continue,
                Ok((answer, decided)) => {
                    let whole = answer == EncryptionAnswer::PlainAsCreated;
                    let deadline = if just_made.is_some() && !whole {
                        self.settle_deadline(&protection).await.or(deadline)
                    } else {
                        deadline
                    };
                    if let Some(deadline) = deadline
                        && asked < deadline
                        && !whole
                    {
                        // Asked again once the settle time is over, or at
                        // once when encryption or the end of the creation
                        // shows meanwhile: a "not found" to a question asked
                        // before then is never taken.
                        self.wait_for_encryption_until(deadline, creation_shown).await;
                        continue;
                    }
                    if whole || deadline.is_some() {
                        self.client.room_settled(self.room_id()).await;
                    }
                    // Saving that took long, the device slept, or it changed
                    // networks: encryption may have been turned on since.
                    if !decided.holds() {
                        outdated += 1;
                        if outdated < ASKED_AT_MOST {
                            continue;
                        }
                        return Err(Error::EncryptionHeld(crate::EncryptionHold::Checking));
                    }
                    return Ok((SendingEncryption::ConfirmedPlain, decided));
                }
                Err(error) => {
                    warn!(room_id = %self.room_id(), %error, "could not ask whether the room is encrypted");
                    self.note_encryption_question(Some(&error));
                    return Err(Error::EncryptionHeld(crate::EncryptionHold::Checking));
                }
            }
        }
    }

    /// Changed for Dirac: when any of `events` (as the homeserver sent them,
    /// read outside sync) is this room's `m.room.encryption` state event
    /// with the empty state key, in any form, the room must be encrypted
    /// from now on, before the events are returned.
    pub async fn observe_encryption_events<'a>(
        &self,
        events: impl Iterator<Item = &'a serde_json::value::RawValue>,
    ) {
        let found = events.into_iter().any(|event| {
            #[derive(serde::Deserialize)]
            struct Keys<'b> {
                #[serde(rename = "type", borrow)]
                kind: Option<std::borrow::Cow<'b, str>>,
                #[serde(borrow)]
                state_key: Option<std::borrow::Cow<'b, str>>,
                #[serde(borrow)]
                room_id: Option<std::borrow::Cow<'b, str>>,
            }
            serde_json::from_str::<Keys<'_>>(event.get()).is_ok_and(|keys| {
                keys.kind.as_deref() == Some("m.room.encryption")
                    && keys.state_key.as_deref() == Some("")
                    && keys.room_id.as_deref().is_none_or(|id| id == self.room_id().as_str())
            })
        });
        if found && let Err(error) = self.client.require_room_encryption(self.room_id()).await {
            // Held in memory; stored again before the next send.
            warn!(room_id = %self.room_id(), %error, "could not store that the room must be encrypted");
        }
    }

    /// Changed for Dirac: whether the room shows encryption here (in any
    /// form), or replaces a room that must be encrypted. A room whose
    /// predecessor this client does not know is not taken as plain for that.
    async fn must_be_encrypted(&self) -> Result<bool> {
        if self.inner.encryption_ever_seen() {
            return Ok(true);
        }
        // What the store keeps of each room this one replaces is read first.
        for predecessor in self.known_predecessors() {
            self.client.room_protection(&predecessor).await?;
        }
        Ok(self.replaces_an_encrypted_room_now())
    }

    /// Changed for Dirac: whether this room must never get plaintext from this
    /// client, reading what the store keeps of it and of the rooms it
    /// replaces: its record requires it, it was seen encrypted, or a room it
    /// replaces must be encrypted. Fails if the store cannot tell.
    pub async fn must_never_get_plaintext(&self) -> Result<bool> {
        Ok(self.client.room_protection(self.room_id()).await?.required
            || self.must_be_encrypted().await?)
    }

    /// Changed for Dirac: the rooms this one replaces, as far as this client
    /// knows them, nearest first: the room its create event names, and any
    /// room whose tombstone names this one, then theirs, at most 16 and none
    /// twice. A link the other end contradicts (a create event naming a room
    /// whose tombstone names another replacement, or a tombstone naming a
    /// room whose create event names another predecessor) is not followed.
    pub(crate) fn known_predecessors(&self) -> Vec<OwnedRoomId> {
        const DEPTH: usize = 16;
        let mut found: Vec<OwnedRoomId> = Vec::new();
        let mut next: Vec<(OwnedRoomId, Option<OwnedRoomId>)> = vec![(
            self.room_id().to_owned(),
            self.inner.predecessor_room().map(|predecessor| predecessor.room_id),
        )];
        while let Some((room_id, named)) = next.pop() {
            if found.len() >= DEPTH {
                break;
            }
            let mut candidates: Vec<OwnedRoomId> = named.iter().cloned().collect();
            for room in self.client.rooms() {
                if room.successor_room().is_some_and(|successor| successor.room_id == room_id)
                    && named.as_ref().is_none_or(|named| named == room.room_id())
                {
                    candidates.push(room.room_id().to_owned());
                }
            }
            for candidate in candidates {
                if candidate == self.room_id() || found.contains(&candidate) {
                    continue;
                }
                let known = self.client.get_room(&candidate);
                if known
                    .as_ref()
                    .and_then(|room| room.successor_room())
                    .is_some_and(|successor| successor.room_id != room_id)
                {
                    continue;
                }
                found.push(candidate.clone());
                let further = known.and_then(|room| room.predecessor_room()).map(|p| p.room_id);
                next.push((candidate, further));
            }
        }
        found
    }

    /// Changed for Dirac: whether a room this one replaces (see
    /// [`Room::known_predecessors`]) must be encrypted, as far as memory
    /// knows now.
    fn replaces_an_encrypted_room_now(&self) -> bool {
        self.known_predecessors().iter().any(|room_id| {
            self.client.get_room(room_id).is_some_and(|room| room.encryption_ever_seen())
                || self.client.protection_in_memory(room_id).is_some_and(|p| p.required)
        })
    }

    /// Changed for Dirac: the room must be encrypted: encrypted if its
    /// encryption is usable here, asking the homeserver for it if it is not
    /// yet, and held otherwise. The requirement is kept for good first.
    async fn encrypted_or_held(&self, protection: &Protection) -> Result<SendingEncryption> {
        if !protection.required
            && let Err(error) = self.client.require_room_encryption(self.room_id()).await
        {
            // Held in memory; stored again before the next decision.
            warn!(room_id = %self.room_id(), %error, "could not store that the room must be encrypted");
        }
        if let Some(decision) = self.usable_encryption() {
            return Ok(decision);
        }
        if let Err(error) = self.read_encryption_state().await {
            debug!(room_id = %self.room_id(), %error, "could not ask for the room's encryption");
        }
        if let Some(decision) = self.usable_encryption() {
            return Ok(decision);
        }
        let refused = self.client.protection_in_memory(self.room_id()).is_some_and(|p| p.refused);
        Err(Error::EncryptionHeld(if refused {
            crate::EncryptionHold::Refused
        } else {
            crate::EncryptionHold::Waiting
        }))
    }

    /// Changed for Dirac: how to send encrypted, if the room's encryption is
    /// known here with settings that can be used.
    fn usable_encryption(&self) -> Option<SendingEncryption> {
        let settings = self.inner.encryption_settings()?;
        settings.algorithm.as_ref()?;
        #[cfg(feature = "experimental-encrypted-state-events")]
        if settings.encrypt_state_events {
            return Some(SendingEncryption::StateEncrypted);
        }
        Some(SendingEncryption::Encrypted)
    }

    /// Changed for Dirac: checks, right before plaintext decided by
    /// [`Room::encryption_state_for_sending`] is handed to the transport,
    /// that nothing known here since forbids it: the account is still in the
    /// room, the room did not show encryption, and nothing requires it.
    /// Synchronous, so that nothing comes between it and the hand-over.
    pub fn check_plain_dispatch(&self) -> Result<()> {
        self.ensure_room_joined()?;
        let predecessors = self.known_predecessors();
        if self.seen_encrypted_with(&predecessors)
            || self.client.plain_blocked_now(self.room_id(), &predecessors)
        {
            return Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting));
        }
        Ok(())
    }

    /// Changed for Dirac: whether this room, or one of `predecessors`, was
    /// seen encrypted here.
    fn seen_encrypted_with(&self, predecessors: &[OwnedRoomId]) -> bool {
        self.inner.encryption_ever_seen()
            || predecessors.iter().any(|room_id| {
                self.client.get_room(room_id).is_some_and(|room| room.encryption_ever_seen())
            })
    }

    /// Changed for Dirac: [`Room::check_plain_dispatch`] as a dispatch guard,
    /// checked by the transport right before plaintext is handed to it,
    /// after every wait that precedes that (see
    /// [`crate::client::futures::SendRequest::with_dispatch_guard`]). It
    /// admits nothing once `decided`, of the decision it goes by
    /// ([`Room::decide_sending_encryption`]), is old.
    pub(crate) fn plain_dispatch_guard(
        &self,
        decided: crate::http_client::Decided,
    ) -> crate::http_client::DispatchGuard {
        let room = self.clone();
        Arc::new(move || {
            if !decided.holds() {
                return None;
            }
            room.ensure_room_joined().ok()?;
            let predecessors = room.known_predecessors();
            let seen = room.seen_encrypted_with(&predecessors);
            room.client.admit_plain_dispatch(room.room_id(), &predecessors, seen)
        })
    }

    /// Changed for Dirac: decides as [`Room::encryption_state_for_sending`]
    /// does, again while that holds the room, for at most 20 seconds: for
    /// what is sent right after creating the room encrypted, which waits for
    /// its encryption.
    pub(crate) async fn settled_encryption_for_sending(&self) -> Result<SendingEncryption> {
        const DEADLINE: Duration = Duration::from_secs(20);
        const PAUSE: Duration = Duration::from_millis(500);
        let settle = async {
            loop {
                match self.encryption_state_for_sending().await {
                    Err(Error::EncryptionHeld(_)) => matrix_sdk_common::sleep::sleep(PAUSE).await,
                    decided => return decided,
                }
            }
        };
        timeout(settle, DEADLINE)
            .await
            .map_err(|_elapsed| Error::EncryptionHeld(crate::EncryptionHold::Waiting))?
    }

    /// Changed for Dirac: when the settle time of the room ends, if it is a
    /// room this account created and its settle time is not over (see
    /// [`ENCRYPTION_SETTLE_TIME`]). A room counts as this account's when its
    /// create event's sender is this account (an additional creator does
    /// not count), or when this client created it. How old it is comes from
    /// the homeserver's own clock, as the create event's age; failing that,
    /// from when this device first knew it as this account's room.
    async fn settle_deadline(&self, protection: &Protection) -> Option<Instant> {
        if protection.settled {
            return None;
        }
        let own = self.client.user_id()?;
        let created_by_account =
            self.inner.create_content().is_some_and(|content| content.creator == own);
        let created_here =
            protection.seen_at.is_some() || self.client.settle_deadline(self.room_id()).is_some();
        if !created_by_account && !created_here {
            return None;
        }
        if let Some(deadline) = self.client.settle_deadline(self.room_id()) {
            return Some(deadline);
        }
        // From when this device first knew the room (its info's first
        // sight, or this client's creation of it): this device's clock,
        // within the bounds of the settle time, also across a restart.
        let observed = [protection.seen_at, self.inner.first_seen_ms()].into_iter().flatten().min();
        let left_by_observation = || {
            observed.map(|observed| {
                ENCRYPTION_SETTLE_TIME.saturating_sub(Duration::from_millis(
                    crate::client::wall_clock_ms().saturating_sub(observed),
                ))
            })
        };
        // From the homeserver's own clock, if it says, anchored when its
        // answer arrives; whichever ends first counts. Not asked for a room
        // known here for longer than that.
        let by_age = if left_by_observation().is_some_and(|left| left.is_zero()) {
            None
        } else {
            self.create_event_age().await.map(|age| ENCRYPTION_SETTLE_TIME.saturating_sub(age))
        };
        let received = Instant::now();
        let by_observation = left_by_observation();
        let remaining = match (by_age, by_observation) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => a.or(b).unwrap_or(ENCRYPTION_SETTLE_TIME),
        };
        let deadline = received + remaining;
        self.client.set_settle_deadline(self.room_id(), deadline).await;
        Some(deadline)
    }

    /// Changed for Dirac: how old the room's create event is, by the
    /// homeserver's clock (its `unsigned.age`, asked for now), if the
    /// homeserver says.
    async fn create_event_age(&self) -> Option<Duration> {
        let event_id = match self
            .client
            .state_store()
            .get_state_event(self.room_id(), StateEventType::RoomCreate, "")
            .await
        {
            Ok(Some(RawAnySyncOrStrippedState::Sync(raw))) => {
                raw.get_field::<OwnedEventId>("event_id").ok().flatten()
            }
            _ => None,
        }
        // From room version 12 on, the room's ID is its create event's.
        .or_else(|| {
            let id = self.room_id().as_str().strip_prefix('!')?;
            (!id.contains(':')).then(|| EventId::parse(format!("${id}")).ok()).flatten()
        })?;
        let request = get_room_event::v3::Request::new(self.room_id().to_owned(), event_id);
        // Bounded, so that a homeserver slow to say how old the room is never
        // keeps a message waiting longer than the settle time.
        let config =
            RequestConfig::new().disable_retry().uncached().timeout(Duration::from_secs(3));
        let send = self.client.send(request).with_request_config(config).into_future();
        let response = timeout(send, Duration::from_secs(3)).await.ok()?.ok()?;
        let age = response.event.get_field::<serde_json::Value>("unsigned").ok().flatten()?;
        let age = age.get("age")?.as_u64()?;
        Some(Duration::from_millis(age))
    }

    /// Changed for Dirac: whether what sync brought of this room, which this
    /// account created, has what a creation writes last: somebody else in
    /// it, or the name this client gave it. Only a reason to ask the
    /// homeserver again; its answer decides.
    fn shows_the_end_of_its_creation(&self) -> bool {
        self.inner.joined_members_count().max(1) + self.inner.invited_members_count() > 1
            || self
                .client
                .creation(self.room_id())
                .and_then(|creation| creation.name)
                .is_some_and(|name| self.inner.name() == Some(name))
    }

    /// Changed for Dirac: waits until `deadline`, or until the room shows
    /// encryption, or something requires it, or the end of its creation
    /// shows, if it did not before (`creation_shown`).
    async fn wait_for_encryption_until(&self, deadline: Instant, creation_shown: bool) {
        const LOOK: Duration = Duration::from_millis(250);
        loop {
            let now = Instant::now();
            if now >= deadline
                || self.inner.encryption_ever_seen()
                || self.client.requires_room_encryption(self.room_id())
                || (!creation_shown && self.shows_the_end_of_its_creation())
            {
                return;
            }
            matrix_sdk_common::sleep::sleep(LOOK.min(deadline - now)).await;
        }
    }

    /// Changed for Dirac: the homeserver was asked whether the room is
    /// encrypted, which failed with `error`, or did not.
    fn note_encryption_question(&self, error: Option<&Error>) {
        let asked = error.and_then(Error::asked_to_wait);
        let answer = error.and_then(Error::as_client_api_error);
        let refused = answer.is_some_and(|answer| {
            let status = answer.status_code;
            status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS
        });
        let mut questions = self.client.locks().encryption_questions_refused.lock().unwrap();
        if refused || asked.is_some() {
            let until = asked.map(|asked| Instant::now() + asked);
            questions.insert(self.room_id().to_owned(), until);
        } else {
            questions.remove(self.room_id());
        }
    }

    /// Changed for Dirac: whether the homeserver answered when it was last
    /// asked whether this room is encrypted, and did not say: nothing is wrong
    /// with the connection then.
    pub fn encryption_question_refused(&self) -> bool {
        let refused = self.client.locks().encryption_questions_refused.lock().unwrap();
        refused.contains_key(self.room_id())
    }

    /// Changed for Dirac: what is left of the wait the homeserver asked for
    /// when it was last asked whether this room is encrypted, and refused.
    /// What is held for that ([`EncryptionHold::Checking`]) needs no other try
    /// before.
    ///
    /// [`EncryptionHold::Checking`]: crate::EncryptionHold::Checking
    pub fn encryption_question_wait(&self) -> Option<Duration> {
        let refused = self.client.locks().encryption_questions_refused.lock().unwrap();
        let until = (*refused.get(self.room_id())?)?;
        let left = until.saturating_duration_since(Instant::now());
        Some(left).filter(|left| !left.is_zero())
    }

    /// Added for Dirac: how long the homeserver asked to wait when a send to
    /// this room failed with `error`, if it did: for the send, or for the
    /// question about the room's encryption before it.
    pub fn asked_to_wait(&self, error: &Error) -> Option<Duration> {
        match error {
            Error::EncryptionHeld(crate::EncryptionHold::Checking) => {
                self.encryption_question_wait()
            }
            _ => error.asked_to_wait(),
        }
    }

    /// Changed for Dirac: asks the homeserver for the room's
    /// `m.room.encryption` event with the empty state key, now: never from a
    /// cache, never one question for two decisions, sent once. Says whether
    /// it is there; only a 404 with `M_NOT_FOUND` says it is not. Any other
    /// answer (another error, a body that cannot be read, no answer within
    /// the deadline) fails. What it finds is saved, and an encryption event
    /// requires encryption from then on. Says with it since when that is
    /// known, for what is sent by it.
    async fn read_encryption_state(&self) -> Result<(bool, crate::http_client::Decided)> {
        let (answer, decided) = self.ask_for_encryption(false).await?;
        Ok((answer == EncryptionAnswer::Encrypted, decided))
    }

    /// Changed for Dirac: [`Room::read_encryption_state`]; with
    /// `whole_state`, by the room's whole state instead of the one event,
    /// which also says whether its creation is over
    /// ([`Room::encryption_in_state`]).
    async fn ask_for_encryption(
        &self,
        whole_state: bool,
    ) -> Result<(EncryptionAnswer, crate::http_client::Decided)> {
        // Long enough for a slow homeserver: one that answers in 15 to 30
        // seconds was asked again and again before, each time with a request
        // it still had to answer, and the message waited all the same.
        const DEADLINE: Duration = Duration::from_secs(45);
        let asked_at = matrix_sdk_base::RoomInfo::encryption_moment();
        let config = RequestConfig::new()
            .disable_retry()
            .uncached()
            .timeout(Duration::from_secs(30))
            .waits_until(Instant::now() + DEADLINE);
        let decided = self.client.http_client().deciding();
        let room_id = self.room_id().to_owned();
        let ask = async {
            if whole_state {
                let request = get_state_events::v3::Request::new(room_id);
                let response = self.client.send(request).with_request_config(config).await?;
                return self.encryption_in_state(&response.room_state);
            }
            let request = get_state_event_for_key::v3::Request::new(
                room_id,
                StateEventType::RoomEncryption,
                "".to_owned(),
            );
            match self.client.send(request).with_request_config(config).await {
                Ok(response) => {
                    let content: PossiblyRedactedRoomEncryptionEventContent =
                        response.into_content().deserialize_as_unchecked()?;
                    // Content alone says nothing of the event it came from:
                    // one without an algorithm (a redacted event, or no event
                    // at all) is no answer, and binds nothing.
                    if content.algorithm.is_none() {
                        return Err(Error::EncryptionHeld(crate::EncryptionHold::Checking));
                    }
                    Ok((EncryptionAnswer::Encrypted, Some(content)))
                }
                Err(err)
                    if err.client_api_error_kind() == Some(&ErrorKind::NotFound)
                        && err
                            .as_client_api_error()
                            .is_some_and(|error| error.status_code == StatusCode::NOT_FOUND) =>
                {
                    Ok((EncryptionAnswer::Plain, None))
                }
                Err(err) => Err(err.into()),
            }
        };
        let answer = match timeout(ask, DEADLINE).await {
            Ok(answer) => answer,
            Err(_elapsed) => return Err(Error::EncryptionHeld(crate::EncryptionHold::Checking)),
        };
        let in_time = decided.asked_within(DEADLINE);
        let decided = decided.answered();
        let (answer, content) = answer?;
        let found = answer == EncryptionAnswer::Encrypted;
        // The device slept, or a browser stopped the page, for longer than
        // is waited.
        if !found && !in_time {
            return Err(Error::EncryptionHeld(crate::EncryptionHold::Checking));
        }
        self.note_encryption_question(None);
        if found {
            // Required at once, before anything else can read the room.
            self.client.require_room_encryption(self.room_id()).await.ok();
            if content.is_none() {
                return Ok((answer, decided));
            }
        }
        self.update_and_save_room_info(|mut room_info| {
            room_info.mark_encryption_state_synced();
            room_info.set_encryption_event(content);
            room_info.mark_encryption_state_confirmed(asked_at);
            (room_info, RoomInfoNotableUpdateReasons::empty())
        })
        .await?;
        Ok((answer, decided))
    }

    /// Changed for Dirac: what the room's whole state, as the homeserver sent
    /// it for one moment, says of its encryption, with the content of its
    /// encryption event if that can be used.
    ///
    /// Of a room this account created it also says whether the creation is
    /// over. A creation writes, in this order: the creator's join, the power
    /// levels, what the preset sets, the initial state (and the encryption a
    /// homeserver adds by itself), the name and the topic, the invitations.
    /// So the state of one moment has all of the initial state if it has
    ///
    /// - an invitation by this account, or
    /// - somebody else who joined, where one can join only when invited, or
    /// - the name or the topic this client created the room with, given as such
    ///   and not in the initial state.
    ///
    /// Anything else (a name of a room another device made, somebody in a
    /// room open to everyone) may be there before the encryption is.
    fn encryption_in_state(
        &self,
        state: &[Raw<ruma::events::AnyStateEvent>],
    ) -> Result<(EncryptionAnswer, Option<PossiblyRedactedRoomEncryptionEventContent>)> {
        #[derive(serde::Deserialize)]
        struct Event {
            #[serde(rename = "type")]
            kind: String,
            state_key: String,
            sender: String,
            content: serde_json::Value,
        }
        let own = self.own_user_id().as_str();
        let creation = self.client.creation(self.room_id());
        let (mut created, mut only_invited) = (false, false);
        let (mut invitation, mut joined, mut named) = (false, false, false);
        for event in state {
            let event: Event = serde_json::from_str(event.json().get())?;
            let field = |name: &str| event.content.get(name).and_then(|value| value.as_str());
            match (event.kind.as_str(), event.state_key.as_str()) {
                // In any form: a redacted one was encryption as well.
                ("m.room.encryption", "") => {
                    let content = serde_json::from_value::<
                        PossiblyRedactedRoomEncryptionEventContent,
                    >(event.content)
                    .ok()
                    .filter(|content| content.algorithm.is_some());
                    return Ok((EncryptionAnswer::Encrypted, content));
                }
                ("m.room.create", "") => created = event.sender == own,
                ("m.room.join_rules", "") => only_invited = field("join_rule") == Some("invite"),
                ("m.room.member", member) if member != own => match field("membership") {
                    Some("invite") => invitation |= event.sender == own,
                    Some("join") => joined = true,
                    _ => (),
                },
                ("m.room.name", "") => {
                    let given = creation.as_ref().and_then(|creation| creation.name.as_deref());
                    named |= event.sender == own && given.is_some() && field("name") == given;
                }
                ("m.room.topic", "") => {
                    let given = creation.as_ref().and_then(|creation| creation.topic.as_deref());
                    named |= event.sender == own && given.is_some() && field("topic") == given;
                }
                _ => (),
            }
        }
        let over = created && (invitation || (joined && only_invited) || named);
        Ok((if over { EncryptionAnswer::PlainAsCreated } else { EncryptionAnswer::Plain }, None))
    }

    /// Reads the room's `m.room.encryption` state event from the homeserver
    /// and saves it. "Not found" means unencrypted; any other failure is
    /// returned, and nothing is saved.
    async fn fetch_encryption_event(&self, request_config: Option<RequestConfig>) -> Result<()> {
        let asked_at = matrix_sdk_base::RoomInfo::encryption_moment();
        let request = get_state_event_for_key::v3::Request::new(
            self.room_id().to_owned(),
            StateEventType::RoomEncryption,
            "".to_owned(),
        );
        let mut send = self.client.send(request);
        if let Some(request_config) = request_config {
            send = send.with_request_config(request_config);
        }
        let response = match send.await {
            Ok(response) => Some(
                response
                    .into_content()
                    .deserialize_as_unchecked::<PossiblyRedactedRoomEncryptionEventContent>()?,
            ),
            // Changed for Dirac: "not encrypted" only from a 404 that says
            // the event is not found, not from an error code alone.
            Err(err)
                if err.client_api_error_kind() == Some(&ErrorKind::NotFound)
                    && err
                        .as_client_api_error()
                        .is_some_and(|error| error.status_code == StatusCode::NOT_FOUND) =>
            {
                None
            }
            Err(err) => return Err(err.into()),
        };
        // Persist the event and the fact that we requested it from the
        // server in `RoomInfo`. An answer that there is none never clears an
        // event sync brought meanwhile (see `RoomInfo::set_encryption_event`).
        self.update_and_save_room_info(|mut room_info| {
            room_info.mark_encryption_state_synced();
            room_info.set_encryption_event(response);
            room_info.mark_encryption_state_confirmed(asked_at);
            (room_info, RoomInfoNotableUpdateReasons::empty())
        })
        .await?;

        Ok(())
    }

    /// Changed for Dirac: finishes the write of this room's encryption that
    /// this client began and that may not have reached the homeserver (see
    /// [`Client::begin_encryption_write`]): asks the homeserver first, and
    /// writes it again, once, if the room is not encrypted. Says what became
    /// of it; [`EncryptionWriteFinished::Again`] carries how long the
    /// homeserver asked to wait, if it did.
    pub async fn finish_encryption_write(&self) -> Result<EncryptionWriteFinished> {
        let _turn = self.client.encryption_write_turn(self.room_id()).await;
        let Some(content) = self.client.room_protection(self.room_id()).await?.pending else {
            return Ok(EncryptionWriteFinished::Done);
        };
        if self.ensure_room_joined().is_err() {
            return Ok(EncryptionWriteFinished::Again(None));
        }
        let again = |error: &Error| {
            EncryptionWriteFinished::Again(
                match error.as_client_api_error().map(|e| e.error_kind()) {
                    Some(Some(ErrorKind::LimitExceeded(limit))) => match limit.retry_after {
                        Some(ruma::api::error::RetryAfter::Delay(delay)) => Some(delay),
                        _ => None,
                    },
                    _ => None,
                },
            )
        };
        match self.read_encryption_state().await {
            Ok((true, _)) => {
                self.client.end_encryption_write(self.room_id(), Some(false)).await;
                return Ok(EncryptionWriteFinished::Done);
            }
            Ok((false, _)) => {}
            Err(error) => return Ok(again(&error)),
        }
        let request = send_state_event::v3::Request::new_raw(
            self.room_id().to_owned(),
            StateEventType::RoomEncryption,
            String::new(),
            Raw::new(&content)
                .map_err(|error| Error::UnknownError(Box::new(error)))?
                .cast_unchecked(),
        );
        let config = self.client.request_config().no_replay();
        match self.client.send(request).with_request_config(config).await {
            Ok(_) => {
                self.client.end_encryption_write(self.room_id(), Some(false)).await;
                Ok(EncryptionWriteFinished::Done)
            }
            Err(error) => {
                let error = Error::from(error);
                if crate::client::encryption_write_refused(&error) {
                    warn!(room_id = %self.room_id(), %error, "the homeserver refused to turn encryption on");
                    self.client.end_encryption_write(self.room_id(), Some(true)).await;
                    Ok(EncryptionWriteFinished::Refused)
                } else {
                    Ok(again(&error))
                }
            }
        }
    }

    /// Check the encryption state of this room.
    ///
    /// If the result is [`EncryptionState::Unknown`], one might want to call
    /// [`Room::request_encryption_state`].
    pub fn encryption_state(&self) -> EncryptionState {
        self.inner.encryption_state()
    }

    /// Force to update the encryption state by calling
    /// [`Room::request_encryption_state`], and then calling
    /// [`Room::encryption_state`].
    ///
    /// This method is useful to ensure the encryption state is up-to-date.
    pub async fn latest_encryption_state(&self) -> Result<EncryptionState> {
        self.request_encryption_state().await?;

        Ok(self.encryption_state())
    }

    /// Gets additional context info about the client crypto.
    #[cfg(feature = "e2e-encryption")]
    pub async fn crypto_context_info(&self) -> CryptoContextInfo {
        let encryption = self.client.encryption();

        let this_device_is_verified = match encryption.get_own_device().await {
            Ok(Some(device)) => device.is_verified_with_cross_signing(),

            // Should not happen, there will always be an own device
            _ => true,
        };

        let backup_exists_on_server =
            encryption.backups().exists_on_server().await.unwrap_or(false);

        CryptoContextInfo {
            device_creation_ts: encryption.device_creation_timestamp().await,
            this_device_is_verified,
            is_backup_configured: encryption.backups().state() == BackupState::Enabled,
            backup_exists_on_server,
        }
    }

    fn are_events_visible(&self) -> bool {
        if let RoomState::Invited = self.inner.state() {
            return matches!(
                self.inner.history_visibility_or_default(),
                HistoryVisibility::WorldReadable | HistoryVisibility::Invited
            );
        }

        true
    }

    /// Sync the member list with the server.
    ///
    /// This method will de-duplicate requests if it is called multiple times in
    /// quick succession, in that case the return value will be `None`. This
    /// method does nothing if the members are already synced.
    ///
    /// Changed for Dirac: waits first while the room's last lists came back
    /// behind, see [`MembersRequestWait`].
    pub async fn sync_members(&self) -> Result<()> {
        if !self.are_events_visible() {
            return Ok(());
        }

        if !self.are_members_synced() {
            // Before the request is shared with others who ask (see
            // `Room::request_members`), so that a message never waits.
            self.wait_for_member_request().await;
            self.request_members().await?;

            // While we're at it, calculate the active service members
            self.update_active_service_members().await?;

            Ok(())
        } else {
            Ok(())
        }
    }

    /// Changed for Dirac: loads the member list for a check of the room
    /// before a room key goes out, which began at `since`, until there is one
    /// it can go by (see `Room::members_known_since()`), with no more
    /// requests than `lists` has left, which wait no longer than `until`; it
    /// never waits for the room's lists that came back behind (see
    /// `MembersRequestWait`).
    #[cfg(feature = "e2e-encryption")]
    pub async fn load_members_for_check(
        &self,
        since: u64,
        lists: &std::sync::atomic::AtomicU32,
        until: Instant,
    ) -> Result<()> {
        if !self.are_events_visible() || self.members_known_since(since) {
            return Ok(());
        }
        self.request_members_for(Some((since, lists)), until).await?;
        self.update_active_service_members().await?;
        Ok(())
    }

    /// Added for Dirac: asks for the member list once, also when the one
    /// stored is complete, for something that began at `since`.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) async fn load_members_again(&self, since: u64) -> Result<()> {
        let lists = std::sync::atomic::AtomicU32::new(1);
        let until = Instant::now() + LONGEST_LOCKED_WAIT;
        self.request_members_for(Some((since, &lists)), until).await?;
        self.update_active_service_members().await?;
        Ok(())
    }

    /// Get a specific member of this room.
    ///
    /// _Note_: This method will fetch the members from the homeserver if the
    /// member list isn't synchronized due to member lazy loading. Because of
    /// that it might panic if it isn't run on a tokio thread.
    ///
    /// Use [get_member_no_sync()](#method.get_member_no_sync) if you want a
    /// method that doesn't do any requests.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The ID of the user that should be fetched out of the
    ///   store.
    pub async fn get_member(&self, user_id: &UserId) -> Result<Option<RoomMember>> {
        self.sync_members().await?;
        self.get_member_no_sync(user_id).await
    }

    /// Get a specific member of this room.
    ///
    /// _Note_: This method will not fetch the members from the homeserver if
    /// the member list isn't synchronized due to member lazy loading. Thus,
    /// members could be missing.
    ///
    /// Use [get_member()](#method.get_member) if you want to ensure to always
    /// have the full member list to chose from.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The ID of the user that should be fetched out of the
    ///   store.
    pub async fn get_member_no_sync(&self, user_id: &UserId) -> Result<Option<RoomMember>> {
        Ok(self
            .inner
            .get_member(user_id)
            .await?
            .map(|member| RoomMember::new(self.client.clone(), member)))
    }

    /// Get members for this room, with the given memberships.
    ///
    /// _Note_: This method will fetch the members from the homeserver if the
    /// member list isn't synchronized due to member lazy loading. Because of
    /// that it might panic if it isn't run on a tokio thread.
    ///
    /// Use [members_no_sync()](#method.members_no_sync) if you want a method
    /// that doesn't do any requests.
    pub async fn members(&self, memberships: RoomMemberships) -> Result<Vec<RoomMember>> {
        self.sync_members().await?;
        self.members_no_sync(memberships).await
    }

    /// Get members for this room, with the given memberships.
    ///
    /// _Note_: This method will not fetch the members from the homeserver if
    /// the member list isn't synchronized due to member lazy loading. Thus,
    /// members could be missing.
    ///
    /// Use [members()](#method.members) if you want to ensure to always get the
    /// full member list.
    pub async fn members_no_sync(&self, memberships: RoomMemberships) -> Result<Vec<RoomMember>> {
        Ok(self
            .inner
            .members(memberships)
            .await?
            .into_iter()
            .map(|member| RoomMember::new(self.client.clone(), member))
            .collect())
    }

    /// Fetch the missing global profiles of this room's joined members in the
    /// background, e.g. after loading the members with [`Room::members()`].
    ///
    /// This returns once the fetch is queued, without waiting for the profiles.
    /// They are announced through
    /// [`Client::subscribe_to_global_profile_updates()`] as they are
    /// stored.
    ///
    /// This does nothing unless the room is joined, global profiles are being
    /// synced (see [`Client::is_global_profile_sync_enabled()`]) and the
    /// homeserver supports [MSC4536]. The first two are needed for the sync to
    /// keep the fetched profiles up to date.
    ///
    /// [MSC4536]: https://github.com/matrix-org/matrix-spec-proposals/pull/4536
    #[cfg(feature = "unstable-msc4536")]
    pub async fn fetch_missing_global_profiles_in_background(&self) -> Result<()> {
        if self.state() != RoomState::Joined {
            return Ok(());
        }

        if !self.client.is_global_profile_sync_enabled().await? {
            return Ok(());
        }

        if !self.client.unstable_features().await?.contains(&FeatureFlag::Msc4536) {
            debug!("The homeserver doesn't support fetching multiple profiles");
            return Ok(());
        }

        let user_ids = self.inner.joined_user_ids().await?;
        self.client.global_profile_fetcher().enqueue(user_ids);

        Ok(())
    }

    /// Get the user IDs of the members with the given memberships, without the
    /// service members. The current user is part of the result. Fetches the
    /// member list if it is not synced yet.
    pub async fn human_member_ids(&self, memberships: RoomMemberships) -> Result<Vec<OwnedUserId>> {
        self.sync_members().await?;
        self.human_member_ids_no_sync(memberships).await
    }

    /// Same as [`Self::human_member_ids`], without a request to the homeserver,
    /// so members can be missing.
    pub async fn human_member_ids_no_sync(
        &self,
        memberships: RoomMemberships,
    ) -> Result<Vec<OwnedUserId>> {
        Ok(self.inner.human_member_ids(memberships).await?)
    }

    /// Sets the display name of the current user within this room.
    ///
    /// _Note_: This is different to [`crate::Account::set_display_name`] which
    /// updates the user's display name across all of their rooms.
    pub async fn set_own_member_display_name(
        &self,
        display_name: Option<String>,
    ) -> Result<send_state_event::v3::Response> {
        let user_id = self.own_user_id();
        let member_event =
            self.get_state_event_static_for_key::<RoomMemberEventContent, _>(user_id).await?;

        let Some(RawSyncOrStrippedState::Sync(raw_event)) = member_event else {
            return Err(Error::InsufficientData);
        };

        let event = raw_event.deserialize()?;

        let mut content = match event {
            SyncStateEvent::Original(original_event) => original_event.content,
            SyncStateEvent::Redacted(redacted_event) => {
                RoomMemberEventContent::new(redacted_event.content.membership)
            }
        };

        content.displayname = display_name;
        self.send_state_event_for_key(user_id, content).await
    }

    /// Get all state events of a given type in this room.
    pub async fn get_state_events(
        &self,
        event_type: StateEventType,
    ) -> Result<Vec<RawAnySyncOrStrippedState>> {
        self.client
            .state_store()
            .get_state_events(self.room_id(), event_type)
            .await
            .map_err(Into::into)
    }

    /// Get all state events of a given statically-known type in this room.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async {
    /// # let room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::{
    ///     events::room::member::RoomMemberEventContent, serde::Raw,
    /// };
    ///
    /// let room_members =
    ///     room.get_state_events_static::<RoomMemberEventContent>().await?;
    /// # anyhow::Ok(())
    /// # };
    /// ```
    pub async fn get_state_events_static<C>(&self) -> Result<Vec<RawSyncOrStrippedState<C>>>
    where
        C: StaticEventContent<IsPrefix = ruma::events::False>
            + StaticStateEventContent
            + RedactContent,
        C::Redacted: RedactedStateEventContent,
    {
        Ok(self.client.state_store().get_state_events_static(self.room_id()).await?)
    }

    /// Get the state events of a given type with the given state keys in this
    /// room.
    pub async fn get_state_events_for_keys(
        &self,
        event_type: StateEventType,
        state_keys: &[&str],
    ) -> Result<Vec<RawAnySyncOrStrippedState>> {
        self.client
            .state_store()
            .get_state_events_for_keys(self.room_id(), event_type, state_keys)
            .await
            .map_err(Into::into)
    }

    /// Get the state events of a given statically-known type with the given
    /// state keys in this room.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async {
    /// # let room: matrix_sdk::Room = todo!();
    /// # let user_ids: &[matrix_sdk::ruma::OwnedUserId] = &[];
    /// use matrix_sdk::ruma::events::room::member::RoomMemberEventContent;
    ///
    /// let room_members = room
    ///     .get_state_events_for_keys_static::<RoomMemberEventContent, _, _>(
    ///         user_ids,
    ///     )
    ///     .await?;
    /// # anyhow::Ok(())
    /// # };
    /// ```
    pub async fn get_state_events_for_keys_static<'a, C, K, I>(
        &self,
        state_keys: I,
    ) -> Result<Vec<RawSyncOrStrippedState<C>>>
    where
        C: StaticEventContent<IsPrefix = ruma::events::False>
            + StaticStateEventContent
            + RedactContent,
        C::StateKey: Borrow<K>,
        C::Redacted: RedactedStateEventContent,
        K: AsRef<str> + Sized + Sync + 'a,
        I: IntoIterator<Item = &'a K> + Send,
        I::IntoIter: Send,
    {
        Ok(self
            .client
            .state_store()
            .get_state_events_for_keys_static(self.room_id(), state_keys)
            .await?)
    }

    /// Get a specific state event in this room.
    pub async fn get_state_event(
        &self,
        event_type: StateEventType,
        state_key: &str,
    ) -> Result<Option<RawAnySyncOrStrippedState>> {
        self.client
            .state_store()
            .get_state_event(self.room_id(), event_type, state_key)
            .await
            .map_err(Into::into)
    }

    /// Get a specific state event of statically-known type with an empty state
    /// key in this room.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async {
    /// # let room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::events::room::power_levels::RoomPowerLevelsEventContent;
    ///
    /// let power_levels = room
    ///     .get_state_event_static::<RoomPowerLevelsEventContent>()
    ///     .await?
    ///     .expect("every room has a power_levels event")
    ///     .deserialize()?;
    /// # anyhow::Ok(())
    /// # };
    /// ```
    pub async fn get_state_event_static<C>(&self) -> Result<Option<RawSyncOrStrippedState<C>>>
    where
        C: StaticEventContent<IsPrefix = ruma::events::False>
            + StaticStateEventContent<StateKey = EmptyStateKey>
            + RedactContent,
        C::Redacted: RedactedStateEventContent,
    {
        self.get_state_event_static_for_key(&EmptyStateKey).await
    }

    /// Get a specific state event of statically-known type in this room.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async {
    /// # let room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::{
    ///     events::room::member::RoomMemberEventContent, serde::Raw, user_id,
    /// };
    ///
    /// let member_event = room
    ///     .get_state_event_static_for_key::<RoomMemberEventContent, _>(user_id!(
    ///         "@alice:example.org"
    ///     ))
    ///     .await?;
    /// # anyhow::Ok(())
    /// # };
    /// ```
    pub async fn get_state_event_static_for_key<C, K>(
        &self,
        state_key: &K,
    ) -> Result<Option<RawSyncOrStrippedState<C>>>
    where
        C: StaticEventContent<IsPrefix = ruma::events::False>
            + StaticStateEventContent
            + RedactContent,
        C::StateKey: Borrow<K>,
        C::Redacted: RedactedStateEventContent,
        K: AsRef<str> + ?Sized + Sync,
    {
        Ok(self
            .client
            .state_store()
            .get_state_event_static_for_key(self.room_id(), state_key)
            .await?)
    }

    /// Returns the parents this room advertises as its parents.
    ///
    /// Results are in no particular order.
    pub async fn parent_spaces(&self) -> Result<impl Stream<Item = Result<ParentSpace>> + '_> {
        // Implements this algorithm:
        // https://spec.matrix.org/v1.8/client-server-api/#mspaceparent-relationships

        // Get all m.space.parent events for this room
        Ok(self
            .get_state_events_static::<SpaceParentEventContent>()
            .await?
            .into_iter()
            // Extract state key (ie. the parent's id) and sender
            .filter_map(|parent_event| match parent_event.deserialize() {
                Ok(SyncOrStrippedState::Sync(SyncStateEvent::Original(e))) => {
                    Some((e.state_key, e.sender))
                }
                Ok(SyncOrStrippedState::Sync(SyncStateEvent::Redacted(_))) => None,
                Ok(SyncOrStrippedState::Stripped(e)) => Some((e.state_key, e.sender)),
                Err(e) => {
                    info!(room_id = ?self.room_id(), "Could not deserialize m.space.parent: {e}");
                    None
                }
            })
            // Check whether the parent recognizes this room as its child
            .map(|(state_key, sender): (OwnedRoomId, OwnedUserId)| async move {
                let Some(parent_room) = self.client.get_room(&state_key) else {
                    // We are not in the room, cannot check if the relationship
                    // is reciprocal TODO: try peeking into the room
                    return Ok(ParentSpace::Unverifiable(state_key));
                };
                // Get the m.space.child state of the parent with this room's id
                // as state key.
                if let Some(child_event) = parent_room
                    .get_state_event_static_for_key::<SpaceChildEventContent, _>(self.room_id())
                    .await?
                {
                    match child_event.deserialize() {
                        Ok(SyncOrStrippedState::Sync(SyncStateEvent::Original(_))) => {
                            // There is a valid m.space.child in the parent
                            // pointing to this room
                            return Ok(ParentSpace::Reciprocal(parent_room));
                        }
                        Ok(SyncOrStrippedState::Sync(SyncStateEvent::Redacted(_))) => {}
                        Ok(SyncOrStrippedState::Stripped(_)) => {}
                        Err(e) => {
                            info!(
                                room_id = ?self.room_id(), parent_room_id = ?state_key,
                                "Could not deserialize m.space.child: {e}"
                            );
                        }
                    }
                    // Otherwise the event is either invalid or redacted. If
                    // redacted it would be missing the `via` key, thereby
                    // invalidating that end of the relationship:
                    // https://spec.matrix.org/v1.8/client-server-api/#mspacechild
                }

                // No reciprocal m.space.child found, let's check if the sender
                // has the power to set it
                let Some(member) = parent_room.get_member(&sender).await? else {
                    // Sender is not even in the parent room
                    return Ok(ParentSpace::Illegitimate(parent_room));
                };

                if member.can_send_state(StateEventType::SpaceChild) {
                    // Sender does have the power to set m.room.child
                    Ok(ParentSpace::WithPowerlevel(parent_room))
                } else {
                    Ok(ParentSpace::Illegitimate(parent_room))
                }
            })
            .collect::<FuturesUnordered<_>>())
    }

    /// Read account data in this room, from storage.
    pub async fn account_data(
        &self,
        data_type: RoomAccountDataEventType,
    ) -> Result<Option<Raw<AnyRoomAccountDataEvent>>> {
        self.client
            .state_store()
            .get_room_account_data_event(self.room_id(), data_type)
            .await
            .map_err(Into::into)
    }

    /// Get account data of a statically-known type in this room, from storage.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async {
    /// # let room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::events::fully_read::FullyReadEventContent;
    ///
    /// match room.account_data_static::<FullyReadEventContent>().await? {
    ///     Some(fully_read) => {
    ///         println!("Found read marker: {:?}", fully_read.deserialize()?)
    ///     }
    ///     None => println!("No read marker for this room"),
    /// }
    /// # anyhow::Ok(())
    /// # };
    /// ```
    pub async fn account_data_static<C>(&self) -> Result<Option<Raw<RoomAccountDataEvent<C>>>>
    where
        C: StaticEventContent<IsPrefix = ruma::events::False> + RoomAccountDataEventContent,
    {
        Ok(self.account_data(C::TYPE.into()).await?.map(Raw::cast_unchecked))
    }

    /// Check if all members of this room are verified and all their devices are
    /// verified.
    ///
    /// Returns true if all devices in the room are verified, otherwise false.
    #[cfg(feature = "e2e-encryption")]
    pub async fn contains_only_verified_devices(&self) -> Result<bool> {
        let user_ids = self
            .client
            .state_store()
            .get_user_ids(self.room_id(), RoomMemberships::empty())
            .await?;

        for user_id in user_ids {
            let devices = self.client.encryption().get_user_devices(&user_id).await?;
            let any_unverified = devices.devices().any(|d| !d.is_verified());

            if any_unverified {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Set the given account data event for this room.
    ///
    /// # Example
    ///
    /// ```
    /// # async {
    /// # let room: matrix_sdk::Room = todo!();
    /// # let event_id: ruma::OwnedEventId = todo!();
    /// use matrix_sdk::ruma::events::fully_read::FullyReadEventContent;
    /// let content = FullyReadEventContent::new(event_id);
    ///
    /// room.set_account_data(content).await?;
    /// # anyhow::Ok(())
    /// # };
    /// ```
    pub async fn set_account_data<T>(
        &self,
        content: T,
    ) -> Result<set_room_account_data::v3::Response>
    where
        T: RoomAccountDataEventContent,
    {
        let own_user = self.client.user_id().ok_or(Error::AuthenticationRequired)?;

        let request = set_room_account_data::v3::Request::new(
            own_user.to_owned(),
            self.room_id().to_owned(),
            &content,
        )?;

        Ok(self.client.send(request).await?)
    }

    /// Set the given raw account data event in this room.
    ///
    /// # Example
    ///
    /// ```
    /// # async {
    /// # let room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::{
    ///     events::{
    ///         AnyRoomAccountDataEventContent, RoomAccountDataEventContent,
    ///         marked_unread::MarkedUnreadEventContent,
    ///     },
    ///     serde::Raw,
    /// };
    /// let marked_unread_content = MarkedUnreadEventContent::new(true);
    /// let full_event: AnyRoomAccountDataEventContent =
    ///     marked_unread_content.clone().into();
    /// room.set_account_data_raw(
    ///     marked_unread_content.event_type(),
    ///     Raw::new(&full_event).unwrap(),
    /// )
    /// .await?;
    /// # anyhow::Ok(())
    /// # };
    /// ```
    pub async fn set_account_data_raw(
        &self,
        event_type: RoomAccountDataEventType,
        content: Raw<AnyRoomAccountDataEventContent>,
    ) -> Result<set_room_account_data::v3::Response> {
        let own_user = self.client.user_id().ok_or(Error::AuthenticationRequired)?;

        let request = set_room_account_data::v3::Request::new_raw(
            own_user.to_owned(),
            self.room_id().to_owned(),
            event_type,
            content,
        );

        Ok(self.client.send(request).await?)
    }

    /// Adds a tag to the room, or updates it if it already exists.
    ///
    /// Returns the [`create_tag::v3::Response`] from the server.
    ///
    /// # Arguments
    ///
    /// - `tag` - The tag to add or update.
    /// - `tag_info` - Information about the tag, generally containing the
    ///   `order` parameter.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::str::FromStr;
    /// # use ruma::events::tag::{TagInfo, TagName, UserTagName};
    /// # async {
    /// # let homeserver = url::Url::parse("http://localhost:8080")?;
    /// # let mut client = matrix_sdk::Client::new(homeserver).await?;
    /// # let room_id = matrix_sdk::ruma::room_id!("!test:localhost");
    /// use matrix_sdk::ruma::events::tag::TagInfo;
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     let mut tag_info = TagInfo::new();
    ///     tag_info.order = Some(0.9);
    ///     let user_tag = UserTagName::from_str("u.work")?;
    ///
    ///     room.set_tag(TagName::User(user_tag), tag_info).await?;
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn set_tag(
        &self,
        tag: TagName,
        tag_info: TagInfo,
    ) -> Result<create_tag::v3::Response> {
        let user_id = self.client.user_id().ok_or(Error::AuthenticationRequired)?;
        let request = create_tag::v3::Request::new(
            user_id.to_owned(),
            self.inner.room_id().to_owned(),
            tag.to_string(),
            tag_info,
        );
        Ok(self.client.send(request).await?)
    }

    /// Removes a tag from the room.
    ///
    /// Returns the [`delete_tag::v3::Response`] from the server.
    ///
    /// # Arguments
    ///
    /// - `tag` - The tag to remove.
    pub async fn remove_tag(&self, tag: TagName) -> Result<delete_tag::v3::Response> {
        let user_id = self.client.user_id().ok_or(Error::AuthenticationRequired)?;
        let request = delete_tag::v3::Request::new(
            user_id.to_owned(),
            self.inner.room_id().to_owned(),
            tag.to_string(),
        );
        Ok(self.client.send(request).await?)
    }

    /// Add or remove the `m.favourite` flag for this room.
    ///
    /// If `is_favourite` is `true`, and the `m.low_priority` tag is set on the
    /// room, the tag will be removed too.
    ///
    /// # Arguments
    ///
    /// - `is_favourite` - Whether to mark this room as favourite.
    /// - `tag_order` - The order of the tag if any.
    pub async fn set_is_favourite(&self, is_favourite: bool, tag_order: Option<f64>) -> Result<()> {
        if is_favourite {
            let tag_info = assign!(TagInfo::new(), { order: tag_order });

            self.set_tag(TagName::Favorite, tag_info).await?;

            if self.is_low_priority() {
                self.remove_tag(TagName::LowPriority).await?;
            }
        } else {
            self.remove_tag(TagName::Favorite).await?;
        }
        Ok(())
    }

    /// Add or remove the `m.lowpriority` flag for this room.
    ///
    /// If `is_low_priority` is `true`, and the `m.favourite` tag is set on the
    /// room, the tag will be removed too.
    ///
    /// # Arguments
    ///
    /// - `is_low_priority` - Whether to mark this room as low_priority or not.
    /// - `tag_order` - The order of the tag if any.
    pub async fn set_is_low_priority(
        &self,
        is_low_priority: bool,
        tag_order: Option<f64>,
    ) -> Result<()> {
        if is_low_priority {
            let tag_info = assign!(TagInfo::new(), { order: tag_order });

            self.set_tag(TagName::LowPriority, tag_info).await?;

            if self.is_favourite() {
                self.remove_tag(TagName::Favorite).await?;
            }
        } else {
            self.remove_tag(TagName::LowPriority).await?;
        }
        Ok(())
    }

    /// Sets whether this room is a DM.
    ///
    /// When setting this room as DM, it will be marked as DM for all active
    /// members of the room. When unsetting this room as DM, it will be unmarked
    /// as DM for all users, not just the members.
    ///
    /// # Arguments
    ///
    /// - `is_direct` - Whether to mark this room as direct.
    pub async fn set_is_direct(&self, is_direct: bool) -> Result<()> {
        let user_id = self.client.user_id().ok_or(Error::AuthenticationRequired)?;

        // As in `Account::mark_as_dm()`: the marks are read from the homeserver,
        // one update at a time. Those in the store miss what another device, or
        // our own last update, changed since the last sync, and sending them
        // would undo that.
        let _guard = self.client.locks().mark_as_dm_lock.lock().await;

        let mut content = self
            .client
            .account()
            .fetch_account_data_static::<DirectEventContent>()
            .await?
            .map(|c| c.deserialize())
            .transpose()?
            .unwrap_or_default();

        let this_room_id = self.inner.room_id();

        if is_direct {
            let mut room_members = self.members(RoomMemberships::ACTIVE).await?;
            room_members.retain(|member| member.user_id() != self.own_user_id());

            for member in room_members {
                let entry = content.entry(member.user_id().into()).or_default();
                if !entry.iter().any(|room_id| room_id == this_room_id) {
                    entry.push(this_room_id.to_owned());
                }
            }
        } else {
            for list in content.values_mut() {
                list.retain(|room_id| *room_id != this_room_id);
            }

            // Remove user ids that don't have any room marked as DM
            content.retain(|_, list| !list.is_empty());
        }

        let request = set_global_account_data::v3::Request::new(user_id.to_owned(), &content)?;

        self.client.send(request).await?;
        Ok(())
    }

    /// Tries to decrypt a room event.
    ///
    /// # Arguments
    ///
    /// - `event` - The room event to be decrypted.
    ///
    /// Returns the decrypted event. In the case of a decryption error, returns
    /// a `TimelineEvent` representing the decryption error.
    #[cfg(feature = "e2e-encryption")]
    #[cfg(not(feature = "experimental-encrypted-state-events"))]
    pub async fn decrypt_event(
        &self,
        event: &Raw<OriginalSyncRoomEncryptedEvent>,
        push_ctx: Option<&PushContext>,
    ) -> Result<TimelineEvent> {
        let machine = self.client.olm_machine().await;
        let machine = machine.as_ref().ok_or(Error::NoOlmMachine)?;

        match machine
            .try_decrypt_room_event(
                event.cast_ref(),
                self.inner.room_id(),
                self.client.decryption_settings(),
            )
            .await?
        {
            RoomEventDecryptionResult::Decrypted(decrypted) => {
                let push_actions = if let Some(push_ctx) = push_ctx {
                    Some(push_ctx.for_event(&decrypted.event).await)
                } else {
                    None
                };
                Ok(TimelineEvent::from_decrypted(decrypted, push_actions))
            }
            RoomEventDecryptionResult::UnableToDecrypt(utd_info) => {
                self.client
                    .encryption()
                    .backups()
                    .maybe_download_room_key(self.room_id().to_owned(), event.clone());
                Ok(TimelineEvent::from_utd(event.clone().cast(), utd_info))
            }
        }
    }

    /// Tries to decrypt a room event.
    ///
    /// # Arguments
    ///
    /// - `event` - The room event to be decrypted.
    ///
    /// Returns the decrypted event. In the case of a decryption error, returns
    /// a `TimelineEvent` representing the decryption error.
    #[cfg(feature = "experimental-encrypted-state-events")]
    pub async fn decrypt_event<T: JsonCastable<EncryptedEvent>>(
        &self,
        event: &Raw<T>,
        push_ctx: Option<&PushContext>,
    ) -> Result<TimelineEvent> {
        let machine = self.client.olm_machine().await;
        let machine = machine.as_ref().ok_or(Error::NoOlmMachine)?;

        match machine
            .try_decrypt_room_event(
                event.cast_ref(),
                self.inner.room_id(),
                self.client.decryption_settings(),
            )
            .await?
        {
            RoomEventDecryptionResult::Decrypted(decrypted) => {
                let push_actions = if let Some(push_ctx) = push_ctx {
                    Some(push_ctx.for_event(&decrypted.event).await)
                } else {
                    None
                };
                Ok(TimelineEvent::from_decrypted(decrypted, push_actions))
            }
            RoomEventDecryptionResult::UnableToDecrypt(utd_info) => {
                self.client
                    .encryption()
                    .backups()
                    .maybe_download_room_key(self.room_id().to_owned(), event.clone());
                // Cast safety: Anything that can be cast to EncryptedEvent must
                // be a timeline event.
                Ok(TimelineEvent::from_utd(event.clone().cast_unchecked(), utd_info))
            }
        }
    }

    /// Changed for Dirac: decrypts an event with the keys this device holds,
    /// and asks the key backup for none, unlike [`Room::decrypt_event`].
    /// `None` where it holds no key for it.
    #[cfg(feature = "e2e-encryption")]
    pub async fn decrypt_event_with_held_keys(
        &self,
        event: &Raw<AnySyncTimelineEvent>,
    ) -> Option<TimelineEvent> {
        let machine = self.client.olm_machine().await;
        let decrypted = machine
            .as_ref()?
            .try_decrypt_room_event(
                event.cast_ref_unchecked(),
                self.inner.room_id(),
                self.client.decryption_settings(),
            )
            .await;
        match decrypted {
            Ok(RoomEventDecryptionResult::Decrypted(decrypted)) => {
                Some(TimelineEvent::from_decrypted(decrypted, None))
            }
            _ => None,
        }
    }

    /// Fetches the [`EncryptionInfo`] for an event decrypted with the supplied
    /// session_id.
    ///
    /// This may be used when we receive an update for a session, and we want to
    /// reflect the changes in messages we have received that were encrypted
    /// with that session, e.g. to remove a warning shield because a device is
    /// now verified.
    ///
    /// # Arguments
    ///
    /// - `session_id` - The ID of the Megolm session to get information for.
    /// - `sender` - The (claimed) sender of the event where the session was
    ///   used.
    #[cfg(feature = "e2e-encryption")]
    pub async fn get_encryption_info(
        &self,
        session_id: &str,
        sender: &UserId,
    ) -> Option<Arc<EncryptionInfo>> {
        let machine = self.client.olm_machine().await;
        let machine = machine.as_ref()?;
        machine.get_session_encryption_info(self.room_id(), session_id, sender).await.ok()
    }

    /// Forces the currently active room key, which is used to encrypt messages,
    /// to be rotated.
    ///
    /// A new room key will be crated and shared with all the room members the
    /// next time a message will be sent. You don't have to call this method,
    /// room keys will be rotated automatically when necessary. This method is
    /// still useful for debugging purposes.
    ///
    /// For more info please take a look a the [`encryption`] module
    /// documentation.
    ///
    /// [`encryption`]: crate::encryption
    #[cfg(feature = "e2e-encryption")]
    pub async fn discard_room_key(&self) -> Result<()> {
        let machine = self.client.olm_machine().await;
        if let Some(machine) = machine.as_ref() {
            machine.discard_room_key(self.inner.room_id()).await?;
            Ok(())
        } else {
            Err(Error::NoOlmMachine)
        }
    }

    /// Ban the user with `UserId` from this room.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user to ban with `UserId`.
    ///
    /// * `reason` - The reason for banning this user.
    #[instrument(skip_all)]
    pub async fn ban_user(&self, user_id: &UserId, reason: Option<&str>) -> Result<()> {
        let request = assign!(
            ban_user::v3::Request::new(self.room_id().to_owned(), user_id.to_owned()),
            { reason: reason.map(ToOwned::to_owned) }
        );
        self.client.send(request).await?;
        Ok(())
    }

    /// Unban the user with `UserId` from this room.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user to unban with `UserId`.
    ///
    /// * `reason` - The reason for unbanning this user.
    #[instrument(skip_all)]
    pub async fn unban_user(&self, user_id: &UserId, reason: Option<&str>) -> Result<()> {
        let request = assign!(
            unban_user::v3::Request::new(self.room_id().to_owned(), user_id.to_owned()),
            { reason: reason.map(ToOwned::to_owned) }
        );
        self.client.send(request).await?;
        Ok(())
    }

    /// Kick a user out of this room.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The `UserId` of the user that should be kicked out of the
    ///   room.
    ///
    /// - `reason` - Optional reason why the room member is being kicked out.
    #[instrument(skip_all)]
    pub async fn kick_user(&self, user_id: &UserId, reason: Option<&str>) -> Result<()> {
        let request = assign!(
            kick_user::v3::Request::new(self.room_id().to_owned(), user_id.to_owned()),
            { reason: reason.map(ToOwned::to_owned) }
        );
        self.client.send(request).await?;
        Ok(())
    }

    /// Invite the specified user by `UserId` to this room.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The `UserId` of the user to invite to the room.
    #[instrument(skip_all)]
    pub async fn invite_user_by_id(&self, user_id: &UserId) -> Result<()> {
        self.invite_user_by_id_with_reason(user_id, None).await
    }

    /// Invite the specified user by `UserId` to this room, saying why.
    ///
    /// Like [`Room::invite_user_by_id`], this shares the room's history with
    /// the invitee first, if the client was built to.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The `UserId` of the user to invite to the room.
    ///
    /// * `reason` - Optional reason for the invite, shown to the invitee.
    #[instrument(skip_all)]
    pub async fn invite_user_by_id_with_reason(
        &self,
        user_id: &UserId,
        reason: Option<&str>,
    ) -> Result<()> {
        // Changed for Dirac: the invite went through when the homeserver took
        // it, whatever became of the history; the detailed answer is
        // `invite_user_sharing_history`'s.
        #[cfg(feature = "e2e-encryption")]
        match self.invite_user_sharing_history(user_id, reason).await {
            Ok(_) => {}
            Err(Error::InvitedWithoutHistory(error)) => {
                warn!(%error, "The invite went through, the room's history did not");
            }
            Err(error) => return Err(error),
        }
        #[cfg(not(feature = "e2e-encryption"))]
        self.send_invite(user_id, reason).await?;
        Ok(())
    }

    /// Changed for Dirac: invites a user, saying why, and shares the room's
    /// history with them, if the client was built to, answering what became
    /// of it.
    ///
    /// The room's history is prepared first, and its key goes to the
    /// invitee only once the homeserver took the invite. When preparing it
    /// or sending it fails, the invite stands and the error is
    /// `Error::InvitedWithoutHistory`; `share_history_with` tries again.
    /// Nothing goes to an invitee whose identity was verified and has been
    /// replaced since (`HistoryNotShared::IdentityReplaced`).
    #[cfg(feature = "e2e-encryption")]
    #[instrument(skip_all)]
    pub async fn invite_user_sharing_history(
        &self,
        user_id: &UserId,
        reason: Option<&str>,
    ) -> Result<crate::InviteHistory> {
        let prepared = if self.client.inner.enable_share_history_on_invite {
            Some(shared_room_history::prepare_room_history(self, user_id, false).await)
        } else {
            None
        };

        self.send_invite(user_id, reason).await?;

        let without_history = |error| Error::InvitedWithoutHistory(Box::new(error));
        Ok(match prepared {
            None => crate::InviteHistory::Off,
            Some(Err(error)) => return Err(without_history(error)),
            Some(Ok(Err(why))) => crate::InviteHistory::NotShared(why),
            Some(Ok(Ok(prepared))) => crate::InviteHistory::Sent(
                shared_room_history::deliver_room_history(self, user_id, prepared)
                    .await
                    .map_err(without_history)?,
            ),
        })
    }

    /// Invite the specified user by `UserId` to this room, without sharing the
    /// room history with them as per [MSC4268].
    ///
    /// This should be used for invites the SDK sends on its own, which the
    /// user did not explicitly ask for, i.e. re-inviting a user to a DM room
    /// to send them a verification request.
    ///
    /// [MSC4268]: https://github.com/matrix-org/matrix-spec-proposals/pull/4268
    #[instrument(skip_all)]
    pub(crate) async fn invite_user_by_id_without_sharing_history(
        &self,
        user_id: &UserId,
    ) -> Result<()> {
        self.send_invite(user_id, None).await
    }

    async fn send_invite(&self, user_id: &UserId, reason: Option<&str>) -> Result<()> {
        let mut invitee = InviteUserId::new(user_id.to_owned());
        invitee.reason = reason.map(ToOwned::to_owned);
        let recipient = InvitationRecipient::UserId(invitee);
        let request = invite_user::v3::Request::new(self.room_id().to_owned(), recipient);
        self.client.send(request).await?;

        // Force a future room members reload before sending any event to
        // prevent UTDs that can happen when some event is sent after a room
        // member has been invited but before the /sync request could fetch the
        // membership change event.
        self.mark_members_missing();
        Ok(())
    }

    /// Changed for Dirac: shares the keys of the room's history with a user
    /// again, after an invite that could not send them
    /// (`Error::InvitedWithoutHistory`), and answers how many of their devices
    /// they were sent to.
    ///
    /// Any member may share a room's history that is shared: the keys go
    /// when the homeserver, asked right before they leave, says that this
    /// account is in the room and the user is invited to it, or joined it no
    /// longer ago than their device takes the history (`HISTORY_ACCEPTED_FOR`).
    /// `Error::HistoryNotShared` says why nothing was sent, and
    /// `Error::HistorySentInPart` that sending stopped part-way.
    #[cfg(feature = "e2e-encryption")]
    #[instrument(skip_all)]
    pub async fn share_history_with(&self, user_id: &UserId) -> Result<usize> {
        let prepared = shared_room_history::prepare_room_history(self, user_id, true)
            .await?
            .map_err(Error::HistoryNotShared)?;
        shared_room_history::deliver_room_history(self, user_id, prepared).await
    }

    /// Invite the specified user by third party id to this room.
    ///
    /// # Arguments
    ///
    /// * `invite_id` - A third party id of a user to invite to the room.
    #[instrument(skip_all)]
    pub async fn invite_user_by_3pid(&self, invite_id: Invite3pid) -> Result<()> {
        let recipient = InvitationRecipient::ThirdPartyId(invite_id);
        let request = invite_user::v3::Request::new(self.room_id().to_owned(), recipient);
        self.client.send(request).await?;

        // Force a future room members reload before sending any event to
        // prevent UTDs that can happen when some event is sent after a room
        // member has been invited but before the /sync request could fetch the
        // membership change event.
        self.mark_members_missing();

        Ok(())
    }

    /// Activate typing notice for this room.
    ///
    /// The typing notice remains active for 4s. It can be deactivate at any
    /// point by setting typing to `false`. If this method is called while the
    /// typing notice is active nothing will happen. This method can be called
    /// on every key stroke, since it will do nothing while typing is active.
    ///
    /// # Arguments
    ///
    /// - `typing` - Whether the user is typing or has stopped typing.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use matrix_sdk::ruma::api::client::typing::create_typing_event::v3::Typing;
    /// # use matrix_sdk::{
    /// #     Client, config::SyncSettings,
    /// #     ruma::room_id,
    /// # };
    /// # use url::Url;
    ///
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let client = Client::new(homeserver).await?;
    /// let room_id = room_id!("!SVkFJHzfwvuaIEawgC:localhost");
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     room.typing_notice(true).await?
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn typing_notice(&self, typing: bool) -> Result<()> {
        self.ensure_room_joined()?;

        // Only send a request to the homeserver if the old timeout has elapsed
        // or the typing notice changed state within the `TYPING_NOTICE_TIMEOUT`
        let send = if let Some(typing_time) =
            self.client.inner.typing_notice_times.read().unwrap().get(self.room_id())
        {
            if typing_time.elapsed() > TYPING_NOTICE_RESEND_TIMEOUT {
                // We always reactivate the typing notice if typing is true or
                // we may need to deactivate it if it's currently active if
                // typing is false
                typing || typing_time.elapsed() <= TYPING_NOTICE_TIMEOUT
            } else {
                // Only send a request when we need to deactivate typing
                !typing
            }
        } else {
            // Typing notice is currently deactivated, therefore, send a request
            // only when it's about to be activated
            typing
        };

        if send {
            self.send_typing_notice(typing).await?;
        }

        Ok(())
    }

    #[instrument(name = "typing_notice", skip(self))]
    async fn send_typing_notice(&self, typing: bool) -> Result<()> {
        let typing = if typing {
            self.client
                .inner
                .typing_notice_times
                .write()
                .unwrap()
                .insert(self.room_id().to_owned(), Instant::now());
            Typing::Yes(TypingInfo::new(TYPING_NOTICE_TIMEOUT))
        } else {
            self.client.inner.typing_notice_times.write().unwrap().remove(self.room_id());
            Typing::No
        };

        let request = create_typing_event::v3::Request::new(
            self.own_user_id().to_owned(),
            self.room_id().to_owned(),
            typing,
        );

        self.client.send(request).await?;

        Ok(())
    }

    /// Send a request to set a single receipt.
    ///
    /// Changed for Dirac: the unread flag of the room is left alone, also by an
    /// unthreaded receipt. The caller unsets it, as only the caller knows
    /// whether it was set before the read.
    ///
    /// # Arguments
    ///
    /// - `receipt_type` - The type of the receipt to set. Note that it is
    ///   possible to set the fully-read marker although it is technically not a
    ///   receipt.
    ///
    /// - `thread` - The thread where this receipt should apply, if any. Note
    ///   that this must be [`ReceiptThread::Unthreaded`] when sending a
    ///   [`ReceiptType::FullyRead`][create_receipt::v3::ReceiptType::FullyRead].
    ///
    /// - `event_id` - The `EventId` of the event to set the receipt on.
    #[instrument(skip_all)]
    pub async fn send_single_receipt(
        &self,
        receipt_type: create_receipt::v3::ReceiptType,
        thread: ReceiptThread,
        event_id: OwnedEventId,
    ) -> Result<()> {
        // Since the receipt type and the thread aren't Hash/Ord, flatten then
        // as a string key.
        let request_key = format!("{}|{}", receipt_type, thread.as_str().unwrap_or("<unthreaded>"));

        self.client
            .inner
            .locks
            .read_receipt_deduplicated_handler
            .run((request_key, event_id.clone()), async {
                let mut request = create_receipt::v3::Request::new(
                    self.room_id().to_owned(),
                    receipt_type,
                    event_id,
                );
                request.thread = thread;

                // Changed for Dirac: sent again while no answer comes.
                self.client.send_until_answered(request, None).await?;

                Ok(())
            })
            .await
    }

    /// Send a request to set multiple receipts at once.
    ///
    /// Changed for Dirac: the unread flag of the room is left alone, as by
    /// [`Room::send_single_receipt`].
    ///
    /// # Arguments
    ///
    /// * `receipts` - The `Receipts` to send.
    ///
    /// If `receipts` is empty, this is a no-op.
    #[instrument(skip_all)]
    pub async fn send_multiple_receipts(&self, receipts: Receipts) -> Result<()> {
        if receipts.is_empty() {
            return Ok(());
        }

        let Receipts { fully_read, public_read_receipt, private_read_receipt } = receipts;
        let request = assign!(set_read_marker::v3::Request::new(self.room_id().to_owned()), {
            fully_read,
            read_receipt: public_read_receipt,
            private_read_receipt,
        });

        // Changed for Dirac: sent again while no answer comes.
        self.client.send_until_answered(request, None).await?;

        Ok(())
    }

    /// Helper function to enable End-to-end encryption in this room.
    /// `encrypted_state_events` is not used unless the
    /// `experimental-encrypted-state-events` feature is enabled.
    #[allow(unused_variables, unused_mut)]
    async fn enable_encryption_inner(&self, encrypted_state_events: bool) -> Result<()> {
        use ruma::{
            EventEncryptionAlgorithm, events::room::encryption::RoomEncryptionEventContent,
        };
        const SYNC_WAIT_TIME: Duration = Duration::from_secs(3);

        if !self.latest_encryption_state().await?.is_encrypted() {
            let mut content =
                RoomEncryptionEventContent::new(EventEncryptionAlgorithm::MegolmV1AesSha2);
            #[cfg(feature = "experimental-encrypted-state-events")]
            if encrypted_state_events {
                content = content.with_encrypted_state();
            }
            // Changed for Dirac: nothing goes out in plaintext from here on,
            // and the write is kept with that until it is known to have
            // arrived (see `Client::begin_encryption_write`).
            let content = serde_json::to_value(&content).map_err(crate::StoreError::Json)?;
            let writing =
                self.client.begin_encryption_write(self.room_id(), content.clone()).await?;
            // Sent once: one that may not have arrived is finished by
            // `Room::finish_encryption_write`, never repeated blindly.
            let config = self.client.request_config().no_replay();
            match self
                .send_state_event_raw("m.room.encryption", "", content)
                .with_request_config(config)
                .await
            {
                Ok(_) => writing.succeeded().await,
                Err(error) => {
                    writing.failed(&error).await;
                    return Err(error);
                }
            }

            // Spin on the sync beat event, since the first sync we receive
            // might not include the encryption event.
            //
            // TODO do we want to return an error here if we time out? This
            // could be quite useful if someone wants to enable encryption and
            // send a message right after it's enabled.
            let res = timeout(
                async {
                    loop {
                        // Listen for sync events, then check if the encryption
                        // state is known.
                        self.client.inner.sync_beat.listen().await;
                        let _state_store_lock =
                            self.client.base_client().state_store_lock().lock().await;

                        if !self.inner.encryption_state().is_unknown() {
                            break;
                        }
                    }
                },
                SYNC_WAIT_TIME,
            )
            .await;

            let store_guard = self.client.base_client().state_store_lock().lock().await;

            // If encryption was enabled, return.
            #[cfg(not(feature = "experimental-encrypted-state-events"))]
            if res.is_ok() && self.inner.encryption_state().is_encrypted() {
                debug!("room successfully marked as encrypted");
                return Ok(());
            }

            // If encryption with state event encryption was enabled, return.
            #[cfg(feature = "experimental-encrypted-state-events")]
            if res.is_ok() && {
                if encrypted_state_events {
                    self.inner.encryption_state().is_state_encrypted()
                } else {
                    self.inner.encryption_state().is_encrypted()
                }
            } {
                debug!("room successfully marked as encrypted");
                return Ok(());
            }

            // If after waiting for multiple syncs, we don't have the encryption
            // state we expect, assume the local encryption state is incorrect;
            // this will cause the SDK to re-request it later for confirmation,
            // instead of assuming it's sync'd and correct (and not encrypted).
            debug!("still not marked as encrypted, marking encryption state as missing");

            self.update_and_save_room_info_with_store_guard(&store_guard, |mut info| {
                info.mark_encryption_state_missing();
                (info, RoomInfoNotableUpdateReasons::empty())
            })
            .await?;
        }

        Ok(())
    }

    /// Enable End-to-end encryption in this room.
    ///
    /// This method will be a noop if encryption is already enabled, otherwise
    /// sends a `m.room.encryption` state event to the room. This might fail if
    /// you don't have the appropriate power level to enable end-to-end
    /// encryption.
    ///
    /// A sync needs to be received to update the local room state. This method
    /// will wait for a sync to be received, this might time out if no sync loop
    /// is running or if the server is slow.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{
    /// #     Client, config::SyncSettings,
    /// #     ruma::room_id,
    /// # };
    /// # use url::Url;
    /// #
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let client = Client::new(homeserver).await?;
    /// # let room_id = room_id!("!test:localhost");
    /// let room_id = room_id!("!SVkFJHzfwvuaIEawgC:localhost");
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     room.enable_encryption().await?
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn enable_encryption(&self) -> Result<()> {
        self.enable_encryption_inner(false).await
    }

    /// Enable End-to-end encryption in this room, opting into experimental
    /// state event encryption.
    ///
    /// This method will be a noop if encryption is already enabled, otherwise
    /// sends a `m.room.encryption` state event to the room. This might fail if
    /// you don't have the appropriate power level to enable end-to-end
    /// encryption.
    ///
    /// A sync needs to be received to update the local room state. This method
    /// will wait for a sync to be received, this might time out if no sync loop
    /// is running or if the server is slow.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{
    /// #     Client, config::SyncSettings,
    /// #     ruma::room_id,
    /// # };
    /// # use url::Url;
    /// #
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let client = Client::new(homeserver).await?;
    /// # let room_id = room_id!("!test:localhost");
    /// let room_id = room_id!("!SVkFJHzfwvuaIEawgC:localhost");
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     room.enable_encryption_with_state_event_encryption().await?
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    #[cfg(feature = "experimental-encrypted-state-events")]
    pub async fn enable_encryption_with_state_event_encryption(&self) -> Result<()> {
        self.enable_encryption_inner(true).await
    }

    /// Changed for Dirac, for tests: whether the next encrypted event of this
    /// room goes out on the last check's result, without reading or asking
    /// about the members and their devices again.
    #[cfg(all(feature = "e2e-encryption", feature = "testing"))]
    #[doc(hidden)]
    pub async fn encryption_ready_unchanged(&self) -> bool {
        futures::encryption_ready_unchanged(self).await
    }

    /// Changed for Dirac: gets an encrypted room ready for the next message,
    /// as sending one does first: its members loaded if they are not known,
    /// the devices of members whose devices are not known or out of date
    /// queried, Olm sessions made with the devices that lack one, and the
    /// room key shared with every device the rules give it to.
    ///
    /// In a room with many devices that takes seconds; done while the user
    /// writes, the message goes out without that wait. The message's own send
    /// waits for a preparation still running, then uses its result if nothing
    /// it went by changed since: the room's members, history visibility and
    /// encryption, what is known of the members' devices and identities (a
    /// sync that says a user's devices changed marks them out of date), and
    /// a member list kept complete by every sync since. Anything that changed
    /// makes the send do all of this again, so a device that appeared since
    /// gets the key, and a member who left or a device that was deleted makes
    /// the key change, as without a preparation.
    ///
    /// Only for a room joined and known to be encrypted from what this client
    /// already has: anything else returns `false` at once, asks the
    /// homeserver nothing and shares nothing. Shares nothing either when
    /// every device has the current room key.
    #[cfg(feature = "e2e-encryption")]
    #[instrument(skip_all, fields(room_id = ?self.room_id()))]
    pub async fn prepare_to_encrypt(&self) -> Result<bool> {
        if self.state() != RoomState::Joined || !self.encryption_state().is_encrypted() {
            return Ok(false);
        }
        if self.client.olm_machine().await.is_none() {
            return Ok(false);
        }
        // A room just opened gets its first answer for its subscription about
        // now, which asks for its members to be loaded again (see
        // `Room::mark_members_missing()`): if that came while this ran, it is
        // done again, so that the message does not wait for it.
        for _ in 0..3 {
            Box::pin(futures::ensure_room_encryption_ready(self, false)).await?;
            if self.are_members_synced() {
                break;
            }
        }
        Ok(true)
    }

    /// Changed for Dirac: learns the devices of the room's members whose
    /// devices are not known or are out of date, as v1.9.3 did as soon as it
    /// had loaded the members of an encrypted room, so that a message written
    /// later, or the preparation for it, does not wait for that. Shares
    /// nothing. Does nothing in a room that is not joined or not known to be
    /// encrypted. Goes by the members stored, also when the list has been
    /// marked incomplete since it was loaded (a room's first subscription
    /// answer does that): a send loads them again and asks about any member
    /// that is new then.
    #[cfg(feature = "e2e-encryption")]
    #[instrument(skip_all, fields(room_id = ?self.room_id()))]
    pub async fn query_member_devices(&self) -> Result<()> {
        if self.state() != RoomState::Joined
            || !self.encryption_state().is_encrypted()
            || self.client.olm_machine().await.is_none()
        {
            return Ok(());
        }
        // One at a time with a preparation or a send, which then finds the
        // devices known.
        let _ready = self.client.room_encryption_ready_lock(self.room_id()).await;
        let until = Instant::now() + LONGEST_LOCKED_WAIT;
        self.query_keys_for_untracked_or_dirty_users(until, Waits::Ahead).await
    }

    /// Share a room key with users in the given room.
    ///
    /// This will create Olm sessions with all the users/device pairs in the
    /// room if necessary and share a room key that can be shared with them.
    ///
    /// Does nothing if no room key needs to be shared.
    ///
    /// Changed for Dirac: the caller holds the room's lock in
    /// `ClientLocks::room_encryption_ready_locks` (or is a test), in place
    /// of the deduplicating handler that let a caller take another's result.
    /// Its requests wait no longer than `until`
    /// ([`RequestConfig::waits_until`]).
    #[cfg(feature = "e2e-encryption")]
    #[instrument(skip_all, fields(room_id = ?self.room_id()))]
    async fn preshare_room_key(&self, since: u64, until: Instant) -> Result<()> {
        self.ensure_room_joined()?;

        // Take and release the lock on the store, if needs be.
        let _guard = self.client.encryption().spin_lock_store(Some(60000)).await?;

        {
            // Changed for Dirac: nobody's one-time keys are claimed by a
            // member list that is not good enough (see `Room::share_room_key`).
            if !self.members_usable_since(since) {
                return Err(Error::RoomKeyRecipientsUnsettled);
            }
            // Changed for Dirac: Olm sessions only with the devices of the
            // users the key goes to (`BaseClient::room_key_recipients()`), as
            // v1.9.3 claimed them: an invited user who does not get the key
            // keeps their one-time keys.
            let members = self.client.base_client().room_key_recipients(&self.inner).await?;
            let members = members.iter().map(Deref::deref);
            self.client.claim_one_time_keys_if_missing(members, until).await?;
        };

        let response = self.share_room_key(since, until).await;

        // If one of the responses failed invalidate the group session
        // as using it would end up in undecryptable messages.
        //
        // Changed for Dirac: not while the homeserver only asks to wait. Its
        // packets stay with the key, which encrypts nothing before all of
        // them went, and the next share goes on with those left; a new key
        // would have to go to every device again.
        if let Err(r) = response {
            if r.asked_to_wait().is_some() {
                return Err(r);
            }
            let machine = self.client.olm_machine().await;
            if let Some(machine) = machine.as_ref() {
                machine.discard_room_key(self.room_id()).await?;
            }
            return Err(r);
        }

        Ok(())
    }

    /// Share a group session for a room.
    ///
    /// # Panics
    ///
    /// Panics if the client isn't logged in.
    #[cfg(feature = "e2e-encryption")]
    #[instrument(skip_all)]
    ///
    /// Changed for Dirac: `since` is when the check that shares it began
    /// (`Room::members_moment`): the key goes by a member list that is
    /// complete or was asked for after that (`Room::members_usable_since`).
    async fn share_room_key(&self, since: u64, until: Instant) -> Result<()> {
        /// How often a packet is handed over that could not go because it had
        /// to wait first.
        const KEY_PACKET_REFUSED_AT_MOST: usize = 5;

        use ruma::api::client::to_device::send_event_to_device;

        use crate::HttpError;

        self.ensure_room_joined()?;

        // Changed for Dirac: what the recipients were collected from. Each
        // packet goes out only while the room is still as it was then (its
        // members, history visibility, encryption settings, the members'
        // devices): one superseded by a change (a device deleted, the history
        // visibility tightened) is dropped with those after it, and the key
        // is discarded, so that the next check collects again and shares a
        // new one.
        let olm = self.client.olm_machine().await.clone();
        let olm = olm.expect("Olm machine wasn't started");
        let dispatch_state = {
            let (room, olm) = (self.clone(), olm.clone());
            move || {
                (
                    room.state_epoch(),
                    olm.recipients_epoch(),
                    room.members_usable_since(since),
                    room.members_gap_at(),
                    format!(
                        "{:?} {:?}",
                        room.history_visibility_or_default(),
                        room.encryption_settings()
                    ),
                )
            }
        };
        let collected = dispatch_state();
        // Changed for Dirac: recipients are only collected from a member list
        // that is good enough when they are, and each packet then goes out
        // only while it still is (above): an earlier one marked incomplete
        // after the room's check began, while the devices were asked for,
        // is no list to share by.
        if !collected.2 {
            warn!("The member list is not good enough, not sharing the room key");
            return Err(Error::RoomKeyRecipientsUnsettled);
        }

        let requests = self.client.base_client().share_room_key(self.room_id()).await?;

        let config = self.client.request_config().waits_until(until);
        for request in requests {
            let first_sent = Instant::now();
            let (mut refused, mut failures, mut refreshed) = (0, 0, false);
            let response = loop {
                let decided = self.client.http_client().deciding();
                let current = dispatch_state();
                if current != collected {
                    warn!(
                        room_state_changed = current.0 != collected.0,
                        recipient_devices_changed = current.1 != collected.1,
                        member_list_completeness_changed = current.2 != collected.2,
                        member_gap = current.3 != collected.3,
                        room_policy_changed = current.4 != collected.4,
                        "The room changed while its key was being shared, dropping the rest"
                    );
                    olm.discard_room_key(self.room_id()).await?;
                    return Err(Error::RoomKeyRecipientsUnsettled);
                }
                // Checked by the transport as well, right before the packet
                // goes. One it did not take, or that is to be sent again,
                // comes back here, and goes to the same devices under the same
                // transaction ID while the room is still as it was.
                let guard: crate::http_client::DispatchGuard = Arc::new({
                    let (dispatch_state, collected) = (dispatch_state.clone(), collected.clone());
                    move || {
                        (decided.holds() && dispatch_state() == collected)
                            .then(crate::http_client::DispatchTicket::uncounted)
                    }
                });
                let packet = send_event_to_device::v3::Request::new_raw(
                    request.event_type.clone(),
                    request.txn_id.clone(),
                    request.messages.clone(),
                );
                let sent = self
                    .client
                    .send(packet)
                    .with_request_config(config)
                    .with_dispatch_guard(Some(guard))
                    .await;
                let error = match sent {
                    Ok(response) => break response,
                    Err(error) => error,
                };
                let again = match &error {
                    HttpError::DispatchRefused => {
                        refused += 1;
                        refused < KEY_PACKET_REFUSED_AT_MOST
                    }
                    HttpError::RefreshedNotReplayed => !std::mem::replace(&mut refreshed, true),
                    _ => {
                        failures += 1;
                        let http_client = self.client.http_client();
                        match http_client.wait_before_again(&error, &config, failures, first_sent) {
                            Some(wait) if config.gives_back(wait) => {
                                return Err(error.given_back(wait).into());
                            }
                            Some(wait) => http_client.pause(wait).await,
                            None => false,
                        }
                    }
                };
                if !again {
                    return Err(error.into());
                }
            };
            // What this client saves for the packet itself (a device told the
            // key is withheld) is no change of what is known of devices, see
            // `CryptoStoreWrapper::save_withheld_marks()`.
            self.client.mark_request_as_sent(&request.txn_id, &response).await?;
        }

        Ok(())
    }

    /// Wait for the room to be fully synced.
    ///
    /// This method makes sure the room that was returned when joining a room
    /// has been echoed back in the sync.
    ///
    /// Warning: This waits until a sync happens and does not return if no sync
    /// is happening. It can also return early when the room is not a joined
    /// room anymore.
    #[instrument(skip_all)]
    pub async fn sync_up(&self) {
        while !self.is_synced() && self.state() == RoomState::Joined {
            let wait_for_beat = self.client.inner.sync_beat.listen();
            // We don't care whether it's a timeout or a sync beat.
            let _ = timeout(wait_for_beat, Duration::from_millis(1000)).await;
        }
    }

    /// Send a message-like event to this room.
    ///
    /// Returns the parsed response from the server.
    ///
    /// If the encryption feature is enabled this method will transparently
    /// encrypt the event if this room is encrypted (except for `m.reaction`
    /// events, which are never encrypted).
    ///
    /// **Note**: If you just want to send an event with custom JSON content to
    /// a room, you can use the [`send_raw()`][Self::send_raw] method for that.
    ///
    /// If you want to set a transaction ID for the event, use
    /// [`.with_transaction_id()`][SendMessageLikeEvent::with_transaction_id]
    /// on the returned value before `.await`ing it.
    ///
    /// # Arguments
    ///
    /// - `content` - The content of the message event.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::sync::{Arc, RwLock};
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # use matrix_sdk::ruma::room_id;
    /// # use serde::{Deserialize, Serialize};
    /// use matrix_sdk::ruma::{
    ///     MilliSecondsSinceUnixEpoch, TransactionId,
    ///     events::{
    ///         macros::EventContent,
    ///         room::message::{RoomMessageEventContent, TextMessageEventContent},
    ///     },
    ///     uint,
    /// };
    ///
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// # let room_id = room_id!("!test:localhost");
    /// let content = RoomMessageEventContent::text_plain("Hello world");
    /// let txn_id = TransactionId::new();
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     room.send(content).with_transaction_id(txn_id).await?;
    /// }
    ///
    /// // Custom events work too:
    /// #[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
    /// #[ruma_event(type = "org.shiny_new_2fa.token", kind = MessageLike)]
    /// struct TokenEventContent {
    ///     token: String,
    ///     #[serde(rename = "exp")]
    ///     expires_at: MilliSecondsSinceUnixEpoch,
    /// }
    ///
    /// # fn generate_token() -> String { todo!() }
    /// let content = TokenEventContent {
    ///     token: generate_token(),
    ///     expires_at: {
    ///         let now = MilliSecondsSinceUnixEpoch::now();
    ///         MilliSecondsSinceUnixEpoch(now.0 + uint!(30_000))
    ///     },
    /// };
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     room.send(content).await?;
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub fn send(&self, content: impl MessageLikeEventContent) -> SendMessageLikeEvent<'_> {
        SendMessageLikeEvent::new(self, content)
    }

    /// Run /keys/query requests for all the non-tracked users, and for users
    /// with an out-of-date device list.
    #[cfg(feature = "e2e-encryption")]
    async fn query_keys_for_untracked_or_dirty_users(
        &self,
        until: Instant,
        waits: Waits,
    ) -> Result<()> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().expect("Olm machine wasn't started");

        let members =
            self.client.state_store().get_user_ids(self.room_id(), RoomMemberships::ACTIVE).await?;

        // Changed for Dirac: from memory, see
        // `OlmMachine::tracked_and_outdated_users()`.
        // A member has no unknown devices iff it was tracked _and_ the tracking
        // is not considered dirty.
        let unknown = async || {
            let (tracked, outdated) = olm.tracked_and_outdated_users().await?;
            let unknown = members
                .iter()
                .filter(|member| !tracked.contains(*member) || outdated.contains(*member))
                .map(|member| &**member);
            Ok::<BTreeSet<&UserId>, crate::Error>(unknown.collect())
        };
        // Changed for Dirac: while the sync that tells of a new device fails,
        // nothing marks its user out of date, so the members are asked about
        // for that alone, by one request at a time. A message that could go
        // without it waits for it for a while only.
        let left = |until: Instant| until.saturating_duration_since(Instant::now());
        let shortly = until.min(waits.until());
        let (mut _one, mut untold) = (None, Untold::default());
        if self.devices_untold(waits) {
            let lock = self.client.locks().untold_devices_lock.lock();
            _one = timeout(lock, left(shortly)).await.ok();
            let mut in_time = _one.is_some();
            // One whose answer is late is not asked a second time.
            while in_time
                && matches!(waits, Waits::Message(_))
                && let Some(mut end) = self.members_under_way(&members)
            {
                in_time = timeout(end.changed(), left(shortly)).await.is_ok();
            }
            if in_time {
                untold = self.members_untold(&members, waits);
                if untold.users.is_empty() {
                    self.members_asked(&untold, &members);
                }
            } else {
                self.members_not_asked(waits);
            }
        }
        let mut about = unknown().await?;
        let limit = left(if about.is_empty() { shortly } else { until });
        about.extend(untold.users.iter().map(|user| &**user));
        if about.is_empty() {
            return Ok(());
        }

        // Changed for Dirac: a request already in flight about them, the
        // sync's or another room's, is waited for rather than sent again.
        olm.wait_for_key_queries_about(&about.into_iter().collect::<Vec<_>>(), limit).await;
        let mut about = unknown().await?;
        if about.is_empty() && !untold.users.is_empty() {
            // Its answer is taken in also when nobody waits for it any more.
            let question = self.members_being_asked(&untold);
            let room = self.clone();
            let asking = async move {
                let asked = room.ask_about_untold(&untold, shortly).await;
                if asked.is_ok() {
                    room.members_asked(&untold, &members);
                }
                drop(question);
                asked
            };
            let asking = spawn(asking.in_current_span());
            match timeout(asking, left(shortly)).await {
                Ok(Ok(Ok(()))) => return Ok(()),
                failed => debug!(?failed, "Going on without news of the members' devices"),
            }
            self.members_not_asked(waits);
            return Ok(());
        }
        about.extend(untold.users.iter().map(|user| &**user));
        if about.is_empty() {
            return Ok(());
        }

        // Changed for Dirac: its answer marks the members up to date, so the
        // next message does not ask for all of them again.
        let _question = self.members_being_asked(&untold);
        let (req_id, request) = olm.query_keys_for_users_tracked(about).await?;
        let config = self.client.request_config().waits_until(until);
        let answer = self.client.keys_query_with(&req_id, request.device_keys, config).await;
        if answer.is_ok() {
            self.members_asked(&untold, &members);
        } else if !untold.users.is_empty() {
            self.members_not_asked(waits);
        }
        answer.map(|_| ())
    }

    /// Added for Dirac: asks about the users of `untold`. A request that fails
    /// is sent again until then, a lost connection included, but not one that
    /// asks about some of them again.
    #[cfg(feature = "e2e-encryption")]
    async fn ask_about_untold(&self, untold: &Untold, until: Instant) -> Result<()> {
        let left = |until: Instant| until.saturating_duration_since(Instant::now());
        let mut backoff = Duration::from_millis(500);
        loop {
            let olm = self.client.olm_machine().await.clone();
            let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
            let users = untold.users.iter().map(|user| &**user);
            let (req_id, request) = olm.query_keys_for_users_tracked(users).await?;
            let config = self.client.request_config().waits_until(until).disable_retry();
            let mut answer =
                std::pin::pin!(self.client.keys_query_with(&req_id, request.device_keys, config));
            let answer = match timeout(&mut answer, left(until)).await {
                Ok(answer) => answer,
                Err(_) => {
                    olm.key_query_is_late(&req_id);
                    answer.await
                }
            };
            let Err(error) = answer else { return Ok(()) };
            let Error::Http(failed) = &error else { return Err(error) };
            let wait = match failed.retry_kind() {
                RetryKind::Transient { retry_after } => retry_after.unwrap_or(backoff),
                RetryKind::NetworkFailure => backoff,
                RetryKind::Permanent => return Err(error),
            };
            if untold.again
                || left(until) < wait + UNTOLD_TIME
                || !self.client.http_client().pause(wait).await
            {
                return Err(error);
            }
            backoff *= 2;
        }
    }

    /// Changed for Dirac: the users a message to this room goes to whose
    /// identity was verified and has been replaced since, as far as is known
    /// here. While there are any, [`Self::send()`] and the send queue refuse
    /// what would be encrypted, with
    /// [`SessionRecipientCollectionError::VerifiedUserChangedIdentity`]: until
    /// each is verified again, or their verification is given up
    /// ([`UserIdentity::withdraw_verification()`]).
    ///
    /// [`SessionRecipientCollectionError::VerifiedUserChangedIdentity`]: matrix_sdk_base::crypto::SessionRecipientCollectionError::VerifiedUserChangedIdentity
    /// [`UserIdentity::withdraw_verification()`]: crate::encryption::identities::UserIdentity::withdraw_verification
    #[cfg(feature = "e2e-encryption")]
    pub async fn recipients_replaced_after_verification(&self) -> Result<Vec<OwnedUserId>> {
        let olm = self.client.olm_machine().await.clone();
        let Some(olm) = olm.as_ref() else { return Ok(Vec::new()) };
        let recipients = self.client.base_client().room_key_recipients(&self.inner).await?;
        let recipients: Vec<&UserId> = recipients.iter().map(Deref::deref).collect();
        Ok(olm.users_replaced_after_verification(&recipients).await?)
    }

    /// Changed for Dirac: the users the room key goes to whose devices are
    /// not known or are out of date now, see
    /// `BaseClient::room_key_recipients()`.
    pub(crate) async fn recipients_not_up_to_date(&self) -> Result<Vec<OwnedUserId>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().expect("Olm machine wasn't started");
        let recipients = self.client.base_client().room_key_recipients(&self.inner).await?;
        let (tracked, outdated) = olm.tracked_and_outdated_users().await?;
        Ok(recipients
            .into_iter()
            .filter(|user| !tracked.contains(user) || outdated.contains(user))
            .collect())
    }

    /// Send a message-like event with custom JSON content to this room.
    ///
    /// Returns the parsed response from the server.
    ///
    /// If the encryption feature is enabled this method will transparently
    /// encrypt the event if this room is encrypted (except for `m.reaction`
    /// events, which are never encrypted).
    ///
    /// This method is equivalent to the [`send()`][Self::send] method but
    /// allows sending custom JSON payloads, e.g. constructed using the
    /// [`serde_json::json!()`] macro.
    ///
    /// If you want to set a transaction ID for the event, use
    /// [`.with_transaction_id()`][SendRawMessageLikeEvent::with_transaction_id]
    /// on the returned value before `.await`ing it. To schedule the event as a
    /// delayed event ([MSC4140]), use
    /// [`.into_delayed()`][SendRawMessageLikeEvent::into_delayed].
    ///
    /// # Arguments
    ///
    /// - `event_type` - The type of the event.
    /// - `content` - The content of the event as a raw JSON value. The argument
    ///   type can be `serde_json::Value`, but also other raw JSON types; for
    ///   the full list check the documentation of
    ///   [`IntoRawMessageLikeEventContent`].
    ///
    /// [MSC4140]: https://github.com/matrix-org/matrix-spec-proposals/pull/4140
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::sync::{Arc, RwLock};
    /// # use matrix_sdk::{Client, config::SyncSettings};
    /// # use url::Url;
    /// # use matrix_sdk::ruma::room_id;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// # let room_id = room_id!("!test:localhost");
    /// use serde_json::json;
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     room.send_raw("m.room.message", json!({ "body": "Hello world" })).await?;
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all, fields(event_type, room_id = ?self.room_id(), transaction_id, is_room_encrypted, event_id))]
    pub fn send_raw<'a>(
        &'a self,
        event_type: &'a str,
        content: impl IntoRawMessageLikeEventContent,
    ) -> SendRawMessageLikeEvent<'a> {
        // Note: the recorded instrument fields are saved in
        // `SendRawMessageLikeEvent::into_future`.
        SendRawMessageLikeEvent::new(self, event_type, content)
    }

    /// Send an attachment to this room.
    ///
    /// This will upload the given data that the reader produces using the
    /// [`upload()`] method and post an event to the given room. If the room is
    /// encrypted and the encryption feature is enabled the upload will be
    /// encrypted.
    ///
    /// This is a convenience method that calls the [`upload()`] and afterwards
    /// the [`send()`].
    ///
    /// # Arguments
    ///
    /// - `filename` - The file name.
    /// - `content_type` - The type of the media, this will be used as the
    /// content-type header.
    /// - `reader` - A `Reader` that will be used to fetch the raw bytes of the
    /// media.
    /// - `config` - Metadata and configuration for the attachment.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::fs;
    /// # use matrix_sdk::{Client, ruma::room_id, attachment::AttachmentConfig};
    /// # use url::Url;
    /// # use mime;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// # let room_id = room_id!("!test:localhost");
    /// let mut image = fs::read("/home/example/my-cat.jpg")?;
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     room.send_attachment(
    ///         "my_favorite_cat.jpg",
    ///         &mime::IMAGE_JPEG,
    ///         image,
    ///         AttachmentConfig::new(),
    ///     ).await?;
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// [`upload()`]: crate::Media::upload
    /// [`send()`]: Self::send
    #[instrument(skip_all)]
    pub fn send_attachment<'a>(
        &'a self,
        filename: impl Into<String>,
        content_type: &'a Mime,
        data: Vec<u8>,
        config: AttachmentConfig,
    ) -> SendAttachment<'a> {
        SendAttachment::new(self, filename.into(), content_type, data, config)
    }

    /// Prepare and send an attachment to this room.
    ///
    /// This will upload the given data that the reader produces using the
    /// [`upload()`](#method.upload) method and post an event to the given room.
    /// If the room is encrypted and the encryption feature is enabled the
    /// upload will be encrypted.
    ///
    /// This is a convenience method that calls the
    /// [`Client::upload()`](#Client::method.upload) and afterwards the
    /// [`send()`](#method.send).
    ///
    /// # Arguments
    ///
    /// - `filename` - The file name.
    /// - `content_type` - The type of the media, this will be used as the
    ///   content-type header.
    ///
    /// - `reader` - A `Reader` that will be used to fetch the raw bytes of the
    ///   media.
    ///
    /// - `config` - Metadata and configuration for the attachment.
    /// - `send_progress` - An observable to transmit forward progress about the
    ///   upload.
    ///
    /// - `store_in_cache` - A boolean defining whether the uploaded media will
    ///   be stored in the cache immediately after a successful upload.
    #[instrument(skip_all)]
    pub(super) async fn prepare_and_send_attachment<'a>(
        &'a self,
        filename: String,
        content_type: &'a Mime,
        data: Vec<u8>,
        mut config: AttachmentConfig,
        send_progress: SharedObservable<TransmissionProgress>,
        store_in_cache: bool,
    ) -> Result<send_message_event::v3::Response> {
        let txn_id = config.txn_id.take();
        let (content, extra_content) = self
            .upload_attachment_impl(
                filename,
                content_type,
                data,
                config,
                send_progress,
                store_in_cache,
                None,
            )
            .await?;

        // Changed for Dirac: sent raw, with the custom fields of the extra
        // content if any, and with what its media went up as (see
        // `SendRawMessageLikeEvent::with_local_media`).
        let event_type = content.event_type().to_string();
        let value = match merge_attachment_extra_content(&content, extra_content)? {
            Some(object) => serde_json::Value::Object(object),
            None => serde_json::to_value(&content)
                .map_err(|error| Error::UnknownError(Box::new(error)))?,
        };
        let local_media = if crate::client::refers_to_unencrypted_media(&value) {
            matrix_sdk_base::store::LocalMediaStatus::Clear
        } else {
            matrix_sdk_base::store::LocalMediaStatus::Encrypted
        };
        let mut fut = self.send_raw(&event_type, value).with_local_media(local_media);
        if let Some(txn_id) = &txn_id {
            fut = fut.with_transaction_id(txn_id);
        }
        fut.await.map(|result| result.response)
    }

    /// Uploads an attachment as [`Room::send_attachment`] does, encrypted in
    /// an encrypted room, and returns the content of the event that would
    /// send it, without sending it: the caller sends it, through the send
    /// queue for instance. The configuration's transaction ID is unused.
    ///
    /// Each upload is decided apart (see
    /// [`Room::encryption_state_for_sending`]). The upload requests are not
    /// retried: the caller tries again as it sees fit.
    pub async fn upload_attachment(
        &self,
        filename: &str,
        content_type: &Mime,
        data: Vec<u8>,
        config: AttachmentConfig,
        send_progress: SharedObservable<TransmissionProgress>,
    ) -> Result<Raw<AnyMessageLikeEventContent>> {
        let (content, extra_content) = self
            .upload_attachment_impl(
                filename.to_owned(),
                content_type,
                data,
                config,
                send_progress,
                false,
                // The caller tries again as it sees fit: one budget, not two.
                Some(self.client.request_config().disable_retry()),
            )
            .await?;
        let value = match merge_attachment_extra_content(&content, extra_content)? {
            Some(object) => serde_json::Value::Object(object),
            None => serde_json::to_value(&content)
                .map_err(|error| Error::UnknownError(Box::new(error)))?,
        };
        Ok(Raw::new(&value).map_err(|error| Error::UnknownError(Box::new(error)))?.cast_unchecked())
    }

    /// Uploads the attachment and its thumbnail, and builds its event's
    /// content, with the extra content to add to it.
    #[allow(clippy::too_many_arguments)]
    async fn upload_attachment_impl(
        &self,
        filename: String,
        content_type: &Mime,
        data: Vec<u8>,
        mut config: AttachmentConfig,
        send_progress: SharedObservable<TransmissionProgress>,
        store_in_cache: bool,
        request_config: Option<RequestConfig>,
    ) -> Result<(RoomMessageEventContent, Option<serde_json::Map<String, serde_json::Value>>)> {
        self.ensure_room_joined()?;

        let extra_content = config.extra_content.take();
        let mentions = config.mentions.take();

        let thumbnail = config.thumbnail.take();

        // If necessary, store caching data for the thumbnail ahead of time.
        let thumbnail_cache_info = if store_in_cache {
            thumbnail
                .as_ref()
                .map(|thumbnail| (thumbnail.data.clone(), thumbnail.height, thumbnail.width))
        } else {
            None
        };

        // Changed for Dirac: decided for each upload apart (see
        // `Room::encryption_state_for_sending`): the thumbnail, then the
        // file. A room that turns out encrypted after the thumbnail went up
        // in plaintext gets both encrypted; the plaintext thumbnail is not
        // used. Plaintext goes up once per decision.
        #[cfg(feature = "e2e-encryption")]
        let (media_source, thumbnail) = 'uploaded: {
            // Asked for before the decision, which would be old after it.
            self.client.load_or_fetch_max_upload_size().await?;
            let config = request_config.unwrap_or_else(|| self.client.request_config());
            let mut unsent = futures::Unsent::new(&self.client, &config);
            let plain_config = config.no_replay();
            let file_config = Media::upload_config(plain_config, &data);
            // Kept while the file is tried again.
            let mut plain_thumbnail = None;
            loop {
                let decided = match self.decide_sending_encryption().await {
                    Ok((state, _)) if state.is_encrypted() => break,
                    Ok((_, decided)) => decided,
                    Err(error) => {
                        let held = matches!(&error, Error::EncryptionHeld(hold)
                            if hold.is_recoverable());
                        let asked = self.asked_to_wait(&error);
                        if held
                            && (plain_thumbnail.is_some() || asked.is_some())
                            && unsent.again(asked).await
                        {
                            continue;
                        }
                        return Err(error);
                    }
                };
                let guard = Some(self.plain_dispatch_guard(decided));
                let media = self.client.media();
                let first = thumbnail.as_ref().filter(|_| plain_thumbnail.is_none());
                let uploaded = match (self.check_plain_dispatch(), first) {
                    (Err(error), _) => Err(error),
                    (Ok(()), Some(thumbnail)) => {
                        let copy = Thumbnail {
                            data: thumbnail.data.clone(),
                            content_type: thumbnail.content_type.clone(),
                            height: thumbnail.height,
                            width: thumbnail.width,
                            size: thumbnail.size,
                        };
                        let progress = send_progress.clone();
                        media
                            .upload_thumbnail(Some(copy), progress, Some(plain_config), guard)
                            .await
                            .map(|uploaded| {
                                plain_thumbnail = uploaded;
                                None
                            })
                    }
                    (Ok(()), None) => media
                        .upload(content_type, data.clone(), Some(file_config))
                        .with_send_progress_observable(send_progress.clone())
                        .with_dispatch_guard(guard)
                        .await
                        .map(Some),
                };
                match uploaded {
                    Ok(Some(response)) => {
                        break 'uploaded (
                            MediaSource::Plain(response.content_uri),
                            plain_thumbnail,
                        );
                    }
                    Ok(None) => {}
                    // Nothing of it went up: not handed over, or refused with
                    // the access token, which is new now, or for a while.
                    Err(error)
                        if (matches!(&error, Error::EncryptionHeld(_))
                            || matches!(&error, Error::Http(http)
                                if matches!(**http, crate::HttpError::RefreshedNotReplayed))
                            || error.asked_to_wait().is_some())
                            && unsent.again(error.asked_to_wait()).await => {}
                    Err(error) => return Err(error),
                }
            }
            self.client
                .upload_encrypted_media_and_thumbnail(
                    &data,
                    thumbnail,
                    send_progress,
                    request_config,
                )
                .await?
        };

        #[cfg(not(feature = "e2e-encryption"))]
        let (media_source, thumbnail) = self
            .client
            .media()
            .upload_plain_media_and_thumbnail(
                content_type,
                data.clone(),
                thumbnail,
                send_progress,
                request_config,
            )
            .await?;

        if store_in_cache {
            let media_store_lock_guard = self.client.media_store().lock().await?;

            // A failure to cache shouldn't prevent the whole upload from
            // finishing properly, so only log errors during caching.

            debug!("caching the media");
            let request =
                MediaRequestParameters { source: media_source.clone(), format: MediaFormat::File };

            if let Err(err) = media_store_lock_guard
                .add_media_content(&request, data, IgnoreMediaRetentionPolicy::No)
                .await
            {
                warn!("unable to cache the media after uploading it: {err}");
            }

            if let Some(((data, height, width), source)) =
                thumbnail_cache_info.zip(thumbnail.as_ref().map(|tuple| &tuple.0))
            {
                debug!("caching the thumbnail");

                let request = MediaRequestParameters {
                    source: source.clone(),
                    format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(width, height)),
                };

                if let Err(err) = media_store_lock_guard
                    .add_media_content(&request, data, IgnoreMediaRetentionPolicy::No)
                    .await
                {
                    warn!("unable to cache the media after uploading it: {err}");
                }
            }
        }

        let content = self
            .make_media_event(
                Room::make_attachment_type(
                    content_type,
                    filename,
                    media_source,
                    config.caption,
                    config.info,
                    thumbnail,
                ),
                mentions,
                config.reply,
            )
            .await?;

        Ok((content, extra_content))
    }

    /// Creates the inner [`MessageType`] for an already-uploaded media file
    /// provided by its source.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn make_attachment_type(
        content_type: &Mime,
        filename: String,
        source: MediaSource,
        caption: Option<TextMessageEventContent>,
        info: Option<AttachmentInfo>,
        thumbnail: Option<(MediaSource, Box<ThumbnailInfo>)>,
    ) -> MessageType {
        make_media_type!(MessageType, content_type, filename, source, caption, info, thumbnail)
    }

    /// Creates the [`RoomMessageEventContent`] based on the message type,
    /// mentions and reply information.
    pub(crate) async fn make_media_event(
        &self,
        msg_type: MessageType,
        mentions: Option<Mentions>,
        reply: Option<Reply>,
    ) -> Result<RoomMessageEventContent> {
        let mut content = RoomMessageEventContent::new(msg_type);
        if let Some(mentions) = mentions {
            content = content.add_mentions(mentions);
        }
        if let Some(reply) = reply {
            // Since we just created the event, there is no relation attached to
            // it. Thus, it is safe to add the reply relation without overriding
            // anything.
            content = self.make_reply_event(content.into(), reply).await?;
        }
        Ok(content)
    }

    /// Creates the inner [`GalleryItemType`] for an already-uploaded media file
    /// provided by its source.
    #[cfg(feature = "unstable-msc4274")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn make_gallery_item_type(
        content_type: &Mime,
        filename: String,
        source: MediaSource,
        caption: Option<TextMessageEventContent>,
        info: Option<AttachmentInfo>,
        thumbnail: Option<(MediaSource, Box<ThumbnailInfo>)>,
    ) -> GalleryItemType {
        make_media_type!(GalleryItemType, content_type, filename, source, caption, info, thumbnail)
    }

    /// Update the power levels of a select set of users of this room.
    ///
    /// Issue a `power_levels` state event request to the server, changing the
    /// given UserId -> Int levels. May fail if the `power_levels` aren't
    /// locally known yet or the server rejects the state event update, e.g.
    /// because of insufficient permissions. Neither permissions to update nor
    /// whether the data might be stale is checked prior to issuing the request.
    pub async fn update_power_levels(
        &self,
        updates: Vec<(&UserId, Int)>,
    ) -> Result<send_state_event::v3::Response> {
        let mut power_levels = self.power_levels().await?;

        for (user_id, new_level) in updates {
            if new_level == power_levels.users_default {
                power_levels.users.remove(user_id);
            } else {
                power_levels.users.insert(user_id.to_owned(), new_level);
            }
        }

        self.send_state_event(RoomPowerLevelsEventContent::try_from(power_levels)?).await
    }

    /// Applies a set of power level changes to this room.
    ///
    /// Any values that are `None` in the given `RoomPowerLevelChanges` will
    /// remain unchanged.
    pub async fn apply_power_level_changes(&self, changes: RoomPowerLevelChanges) -> Result<()> {
        let mut power_levels = self.power_levels().await?;
        power_levels.apply(changes)?;
        self.send_state_event(RoomPowerLevelsEventContent::try_from(power_levels)?).await?;
        Ok(())
    }

    /// Resets the room's power levels to the default values
    ///
    /// [spec]: https://spec.matrix.org/v1.9/client-server-api/#mroompower_levels
    pub async fn reset_power_levels(&self) -> Result<RoomPowerLevels> {
        let creators = self.creators().unwrap_or_default();
        let rules = self.clone_info().room_version_rules_or_default();

        let default_power_levels =
            RoomPowerLevels::new(RoomPowerLevelsSource::None, &rules.authorization, creators);
        let changes = RoomPowerLevelChanges::from(default_power_levels);
        self.apply_power_level_changes(changes).await?;
        Ok(self.power_levels().await?)
    }

    /// Gets the suggested role for the user with the provided `user_id`.
    ///
    /// This method checks the `RoomPowerLevels` events instead of loading the
    /// member list and looking for the member.
    pub async fn get_suggested_user_role(&self, user_id: &UserId) -> Result<RoomMemberRole> {
        let power_level = self.get_user_power_level(user_id).await?;
        Ok(RoomMemberRole::suggested_role_for_power_level(power_level))
    }

    /// Gets the power level the user with the provided `user_id`.
    ///
    /// This method checks the `RoomPowerLevels` events instead of loading the
    /// member list and looking for the member.
    pub async fn get_user_power_level(&self, user_id: &UserId) -> Result<UserPowerLevel> {
        let event = self.power_levels().await?;
        Ok(event.for_user(user_id))
    }

    /// Gets a map with the `UserId` of users with power levels other than `0`
    /// and this power level.
    pub async fn users_with_power_levels(&self) -> HashMap<OwnedUserId, i64> {
        let power_levels = self.power_levels().await.ok();
        let mut user_power_levels = HashMap::<OwnedUserId, i64>::new();
        if let Some(power_levels) = power_levels {
            for (id, level) in power_levels.users.into_iter() {
                user_power_levels.insert(id, level.into());
            }
        }
        user_power_levels
    }

    /// Sets the name of this room.
    pub async fn set_name(&self, name: String) -> Result<send_state_event::v3::Response> {
        self.send_state_event(RoomNameEventContent::new(name)).await
    }

    /// Sets a new topic for this room.
    pub async fn set_room_topic(&self, topic: &str) -> Result<send_state_event::v3::Response> {
        self.send_state_event(RoomTopicEventContent::new(topic.into())).await
    }

    /// Sets the new avatar url for this room.
    ///
    /// # Arguments
    ///
    /// - `avatar_url` - The owned Matrix uri that represents the avatar
    /// - `info` - The optional image info that can be provided for the avatar
    pub async fn set_avatar_url(
        &self,
        url: &MxcUri,
        info: Option<avatar::ImageInfo>,
    ) -> Result<send_state_event::v3::Response> {
        self.ensure_room_joined()?;

        let mut room_avatar_event = RoomAvatarEventContent::new();
        room_avatar_event.url = Some(url.to_owned());
        room_avatar_event.info = info.map(Box::new);

        self.send_state_event(room_avatar_event).await
    }

    /// Removes the avatar from the room
    pub async fn remove_avatar(&self) -> Result<send_state_event::v3::Response> {
        self.send_state_event(RoomAvatarEventContent::new()).await
    }

    /// Uploads a new avatar for this room.
    ///
    /// # Arguments
    ///
    /// - `mime` - The mime type describing the data
    /// - `data` - The data representation of the avatar
    /// - `info` - The optional image info provided for the avatar, the blurhash
    ///   and the mimetype will always be updated
    pub async fn upload_avatar(
        &self,
        mime: &Mime,
        data: Vec<u8>,
        info: Option<avatar::ImageInfo>,
    ) -> Result<send_state_event::v3::Response> {
        self.ensure_room_joined()?;

        let upload_response = self.client.media().upload(mime, data, None).await?;
        let mut info = info.unwrap_or_default();
        info.blurhash = upload_response.blurhash;
        info.mimetype = Some(mime.to_string());

        self.set_avatar_url(&upload_response.content_uri, Some(info)).await
    }

    /// Send a state event with an empty state key to the homeserver.
    ///
    /// For state events with a non-empty state key, see
    /// [`send_state_event_for_key`][Self::send_state_event_for_key].
    ///
    /// Returns the parsed response from the server.
    ///
    /// # Arguments
    ///
    /// - `content` - The content of the state event.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use serde::{Deserialize, Serialize};
    /// # async {
    /// # let joined_room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::{
    ///     EventEncryptionAlgorithm,
    ///     events::{
    ///         EmptyStateKey, macros::EventContent,
    ///         room::encryption::RoomEncryptionEventContent,
    ///     },
    /// };
    ///
    /// let encryption_event_content = RoomEncryptionEventContent::new(
    ///     EventEncryptionAlgorithm::MegolmV1AesSha2,
    /// );
    /// joined_room.send_state_event(encryption_event_content).await?;
    ///
    /// // Custom event:
    /// #[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
    /// #[ruma_event(
    ///     type = "org.matrix.msc_9000.xxx",
    ///     kind = State,
    ///     state_key_type = EmptyStateKey,
    /// )]
    /// struct XxxStateEventContent {/* fields... */}
    ///
    /// let content: XxxStateEventContent = todo!();
    /// joined_room.send_state_event(content).await?;
    /// # anyhow::Ok(()) };
    /// ```
    #[cfg(not(feature = "experimental-encrypted-state-events"))]
    #[instrument(skip_all)]
    pub async fn send_state_event(
        &self,
        content: impl StateEventContent<StateKey = EmptyStateKey>,
    ) -> Result<send_state_event::v3::Response> {
        self.send_state_event_for_key(&EmptyStateKey, content).await
    }

    /// Send a state event with an empty state key to the homeserver.
    ///
    /// For state events with a non-empty state key, see
    /// [`send_state_event_for_key`][Self::send_state_event_for_key].
    ///
    /// If the experimental state event encryption feature is enabled, this
    /// method will transparently encrypt the event if this room is encrypted
    /// (except if the event type is considered critical for the room to
    /// function, as outlined in [MSC4362][msc4362]).
    ///
    /// Returns the parsed response from the server.
    ///
    /// # Arguments
    ///
    /// - `content` - The content of the state event.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use serde::{Deserialize, Serialize};
    /// # async {
    /// # let joined_room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::{
    ///     EventEncryptionAlgorithm,
    ///     events::{
    ///         EmptyStateKey, macros::EventContent,
    ///         room::encryption::RoomEncryptionEventContent,
    ///     },
    /// };
    ///
    /// let encryption_event_content = RoomEncryptionEventContent::new(
    ///     EventEncryptionAlgorithm::MegolmV1AesSha2,
    /// );
    /// joined_room.send_state_event(encryption_event_content).await?;
    ///
    /// // Custom event:
    /// #[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
    /// #[ruma_event(
    ///     type = "org.matrix.msc_9000.xxx",
    ///     kind = State,
    ///     state_key_type = EmptyStateKey,
    /// )]
    /// struct XxxStateEventContent {/* fields... */}
    ///
    /// let content: XxxStateEventContent = todo!();
    /// joined_room.send_state_event(content).await?;
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// [msc4362]: https://github.com/matrix-org/matrix-spec-proposals/blob/travis/msc/encrypted-state/proposals/4362-encrypted-state.md
    #[cfg(feature = "experimental-encrypted-state-events")]
    #[instrument(skip_all)]
    pub fn send_state_event<'a>(
        &'a self,
        content: impl StateEventContent<StateKey = EmptyStateKey>,
    ) -> SendStateEvent<'a> {
        self.send_state_event_for_key(&EmptyStateKey, content)
    }

    /// Send a state event to the homeserver.
    ///
    /// Returns the parsed response from the server.
    ///
    /// # Arguments
    ///
    /// - `content` - The content of the state event.
    /// - `state_key` - A unique key which defines the overwriting semantics for
    ///   this piece of room state.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use serde::{Deserialize, Serialize};
    /// # async {
    /// # let joined_room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::{
    ///     events::{
    ///         macros::EventContent,
    ///         room::member::{RoomMemberEventContent, MembershipState},
    ///     },
    ///     mxc_uri,
    /// };
    ///
    /// let avatar_url = mxc_uri!("mxc://example.org/avatar").to_owned();
    /// let mut content = RoomMemberEventContent::new(MembershipState::Join);
    /// content.avatar_url = Some(avatar_url);
    ///
    /// joined_room.send_state_event_for_key(ruma::user_id!("@foo:bar.com"), content).await?;
    ///
    /// // Custom event:
    /// #[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
    /// #[ruma_event(type = "org.matrix.msc_9000.xxx", kind = State, state_key_type = String)]
    /// struct XxxStateEventContent { /* fields... */ }
    ///
    /// let content: XxxStateEventContent = todo!();
    /// joined_room.send_state_event_for_key("foo", content).await?;
    /// # anyhow::Ok(()) };
    /// ```
    #[cfg(not(feature = "experimental-encrypted-state-events"))]
    pub async fn send_state_event_for_key<C, K>(
        &self,
        state_key: &K,
        content: C,
    ) -> Result<send_state_event::v3::Response>
    where
        C: StateEventContent,
        C::StateKey: Borrow<K>,
        K: AsRef<str> + ?Sized,
    {
        self.ensure_room_joined()?;
        let request =
            send_state_event::v3::Request::new(self.room_id().to_owned(), state_key, &content)?;
        let response = self.client.send(request).await?;
        Ok(response)
    }

    /// Send a state event to the homeserver. If state encryption is enabled in
    /// this room, the event will be encrypted.
    ///
    /// If the experimental state event encryption feature is enabled, this
    /// method will transparently encrypt the event if this room is encrypted
    /// (except if the event type is considered critical for the room to
    /// function, as outlined in [MSC4362][msc4362]).
    ///
    /// Returns the parsed response from the server.
    ///
    /// # Arguments
    ///
    /// - `content` - The content of the state event.
    /// - `state_key` - A unique key which defines the overwriting semantics for
    ///   this piece of room state.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use serde::{Deserialize, Serialize};
    /// # async {
    /// # let joined_room: matrix_sdk::Room = todo!();
    /// use matrix_sdk::ruma::{
    ///     events::{
    ///         macros::EventContent,
    ///         room::member::{RoomMemberEventContent, MembershipState},
    ///     },
    ///     mxc_uri,
    /// };
    ///
    /// let avatar_url = mxc_uri!("mxc://example.org/avatar").to_owned();
    /// let mut content = RoomMemberEventContent::new(MembershipState::Join);
    /// content.avatar_url = Some(avatar_url);
    ///
    /// joined_room.send_state_event_for_key(ruma::user_id!("@foo:bar.com"), content).await?;
    ///
    /// // Custom event:
    /// #[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
    /// #[ruma_event(type = "org.matrix.msc_9000.xxx", kind = State, state_key_type = String)]
    /// struct XxxStateEventContent { /* fields... */ }
    ///
    /// let content: XxxStateEventContent = todo!();
    /// joined_room.send_state_event_for_key("foo", content).await?;
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// [msc4362]: https://github.com/matrix-org/matrix-spec-proposals/pull/4362
    #[cfg(feature = "experimental-encrypted-state-events")]
    pub fn send_state_event_for_key<'a, C, K>(
        &'a self,
        state_key: &K,
        content: C,
    ) -> SendStateEvent<'a>
    where
        C: StateEventContent,
        C::StateKey: Borrow<K>,
        K: AsRef<str> + ?Sized,
    {
        SendStateEvent::new(self, state_key, content)
    }

    /// Send a raw room state event to the homeserver.
    ///
    /// If the experimental state event encryption feature is enabled, this
    /// method will transparently encrypt the event if this room is encrypted
    /// (except if the event type is considered critical for the room to
    /// function, as outlined in [MSC4362][msc4362]).
    ///
    /// Returns the parsed response from the server.
    ///
    /// To schedule the event as a delayed event ([MSC4140]), use
    /// [`.into_delayed()`][SendRawStateEvent::into_delayed] on the returned
    /// value before `.await`ing it.
    ///
    /// # Arguments
    ///
    /// - `event_type` - The type of the event that we're sending out.
    /// - `state_key` - A unique key which defines the overwriting semantics for
    /// this piece of room state. This value is often a zero-length string.
    /// - `content` - The content of the event as a raw JSON value. The argument
    ///   type can be `serde_json::Value`, but also other raw JSON types; for
    ///   the full list check the documentation of [`IntoRawStateEventContent`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use serde_json::json;
    ///
    /// # async {
    /// # let homeserver = url::Url::parse("http://localhost:8080")?;
    /// # let mut client = matrix_sdk::Client::new(homeserver).await?;
    /// # let room_id = matrix_sdk::ruma::room_id!("!test:localhost");
    ///
    /// if let Some(room) = client.get_room(&room_id) {
    ///     room.send_state_event_raw("m.room.member", "", json!({
    ///         "avatar_url": "mxc://example.org/SEsfnsuifSDFSSEF",
    ///         "displayname": "Alice Margatroid",
    ///         "membership": "join",
    ///     })).await?;
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// [MSC4140]: https://github.com/matrix-org/matrix-spec-proposals/pull/4140
    /// [msc4362]: https://github.com/matrix-org/matrix-spec-proposals/pull/4362
    #[instrument(skip_all)]
    pub fn send_state_event_raw<'a>(
        &'a self,
        event_type: &'a str,
        state_key: &'a str,
        content: impl IntoRawStateEventContent,
    ) -> SendRawStateEvent<'a> {
        SendRawStateEvent::new(self, event_type, state_key, content)
    }

    /// Strips all information out of an event of the room.
    ///
    /// Returns the [`redact_event::v3::Response`] from the server.
    ///
    /// This cannot be undone. Users may redact their own events, and any user
    /// with a power level greater than or equal to the redact power level of
    /// the room may redact events there.
    ///
    /// # Arguments
    ///
    /// - `event_id` - The ID of the event to redact
    /// - `reason` - The reason for the event being redacted.
    /// - `txn_id` - A unique ID that can be attached to this event as
    /// its transaction ID. If not given one is created for the message.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::ruma::event_id;
    ///
    /// # async {
    /// # let homeserver = url::Url::parse("http://localhost:8080")?;
    /// # let mut client = matrix_sdk::Client::new(homeserver).await?;
    /// # let room_id = matrix_sdk::ruma::room_id!("!test:localhost");
    /// #
    /// if let Some(room) = client.get_room(&room_id) {
    ///     let event_id = event_id!("$xxxxxx:example.org");
    ///     let reason = Some("Indecent material");
    ///     room.redact(&event_id, reason, None).await?;
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn redact(
        &self,
        event_id: &EventId,
        reason: Option<&str>,
        txn_id: Option<OwnedTransactionId>,
    ) -> HttpResult<redact_event::v3::Response> {
        self.redact_with_config(event_id, reason, txn_id, None).await
    }

    /// Added for Dirac: [`Self::redact`] with a request configuration of the
    /// caller's.
    pub async fn redact_with_config(
        &self,
        event_id: &EventId,
        reason: Option<&str>,
        txn_id: Option<OwnedTransactionId>,
        config: Option<RequestConfig>,
    ) -> HttpResult<redact_event::v3::Response> {
        let txn_id = txn_id.unwrap_or_else(TransactionId::new);
        let observer = self.client.redaction_observer();
        if let Some(observer) = &observer
            && let Err(why) = observer.sending(self.room_id(), event_id, &txn_id).await
        {
            // Not sent: what must know of it could not be told.
            return Err(crate::HttpError::Transport(format!(
                "the redaction was not sent, as it could not be recorded: {why}"
            )));
        }
        let request = assign!(
            redact_event::v3::Request::new(self.room_id().to_owned(), event_id.to_owned(), txn_id.clone()),
            { reason: reason.map(ToOwned::to_owned) }
        );

        let response = self.client.send(request).with_request_config(config).await;
        if let Some(observer) = observer {
            let outcome = match &response {
                Ok(_) => RedactionOutcome::Accepted,
                Err(error)
                    if error
                        .as_client_api_error()
                        .is_some_and(|error| error.status_code.is_client_error()) =>
                {
                    RedactionOutcome::Refused
                }
                Err(_) => RedactionOutcome::Unknown,
            };
            observer.answered(&txn_id, outcome).await;
        }
        response
    }

    /// Get a list of servers that should know this room.
    ///
    /// Uses the synced members of the room and the suggested
    /// [routing algorithm] from the Matrix spec.
    ///
    /// Returns at most three servers.
    ///
    /// [routing algorithm]: https://spec.matrix.org/v1.3/appendices/#routing
    pub async fn route(&self) -> Result<Vec<OwnedServerName>> {
        let acl_ev = self
            .get_state_event_static::<RoomServerAclEventContent>()
            .await?
            .and_then(|ev| ev.deserialize().ok());
        let acl = acl_ev.as_ref().and_then(|ev| match ev {
            SyncOrStrippedState::Sync(ev) => ev.as_original().map(|ev| &ev.content),
            SyncOrStrippedState::Stripped(ev) => Some(&ev.content),
        });

        // Filter out server names that:
        //
        // - Are blocked due to server ACLs
        // - Are IP addresses
        let members: Vec<_> = self
            .members_no_sync(RoomMemberships::JOIN)
            .await?
            .into_iter()
            .filter(|member| {
                let server = member.user_id().server_name();
                acl.filter(|acl| !acl.is_allowed(server)).is_none() && !server.is_ip_literal()
            })
            .collect();

        // Get the server of the highest power level user in the room, provided
        // they are at least power level 50.
        let max = members
            .iter()
            .max_by_key(|member| member.power_level())
            .filter(|max| max.power_level() >= int!(50))
            .map(|member| member.user_id().server_name());

        // Sort the servers by population.
        let servers = members
            .iter()
            .map(|member| member.user_id().server_name())
            .filter(|server| max.filter(|max| max == server).is_none())
            .fold(BTreeMap::<_, u32>::new(), |mut servers, server| {
                *servers.entry(server).or_default() += 1;
                servers
            });
        let mut servers: Vec<_> = servers.into_iter().collect();
        servers.sort_unstable_by(|(_, count_a), (_, count_b)| count_b.cmp(count_a));

        Ok(max
            .into_iter()
            .chain(servers.into_iter().map(|(name, _)| name))
            .take(3)
            .map(ToOwned::to_owned)
            .collect())
    }

    /// Get a `matrix.to` permalink to this room.
    ///
    /// If this room has an alias, we use it. Otherwise, we try to use the
    /// synced members in the room for [routing] the room ID.
    ///
    /// [routing]: https://spec.matrix.org/v1.3/appendices/#routing
    pub async fn matrix_to_permalink(&self) -> Result<MatrixToUri> {
        if let Some(alias) = self.canonical_alias().or_else(|| self.alt_aliases().pop()) {
            return Ok(alias.matrix_to_uri());
        }

        let via = self.route().await?;
        Ok(self.room_id().matrix_to_uri_via(via))
    }

    /// Get a `matrix:` permalink to this room.
    ///
    /// If this room has an alias, we use it. Otherwise, we try to use the
    /// synced members in the room for [routing] the room ID.
    ///
    /// # Arguments
    ///
    /// - `join` - Whether the user should join the room.
    ///
    /// [routing]: https://spec.matrix.org/v1.3/appendices/#routing
    pub async fn matrix_permalink(&self, join: bool) -> Result<MatrixUri> {
        if let Some(alias) = self.canonical_alias().or_else(|| self.alt_aliases().pop()) {
            return Ok(alias.matrix_uri(join));
        }

        let via = self.route().await?;
        Ok(self.room_id().matrix_uri_via(via, join))
    }

    /// Get a `matrix.to` permalink to an event in this room.
    ///
    /// We try to use the synced members in the room for [routing] the room ID.
    ///
    /// _Note_: This method does not check if the given event ID is actually
    /// part of this room. It needs to be checked before calling this method
    /// otherwise the permalink won't work.
    ///
    /// # Arguments
    ///
    /// - `event_id` - The ID of the event.
    ///
    /// [routing]: https://spec.matrix.org/v1.3/appendices/#routing
    pub async fn matrix_to_event_permalink(
        &self,
        event_id: impl Into<OwnedEventId>,
    ) -> Result<MatrixToUri> {
        // Don't use the alias because an event is tied to a room ID, but an
        // alias might point to another room, e.g. after a room upgrade.
        let via = self.route().await?;
        Ok(self.room_id().matrix_to_event_uri_via(event_id, via))
    }

    /// Get a `matrix:` permalink to an event in this room.
    ///
    /// We try to use the synced members in the room for [routing] the room ID.
    ///
    /// _Note_: This method does not check if the given event ID is actually
    /// part of this room. It needs to be checked before calling this method
    /// otherwise the permalink won't work.
    ///
    /// # Arguments
    ///
    /// - `event_id` - The ID of the event.
    ///
    /// [routing]: https://spec.matrix.org/v1.3/appendices/#routing
    pub async fn matrix_event_permalink(
        &self,
        event_id: impl Into<OwnedEventId>,
    ) -> Result<MatrixUri> {
        // Don't use the alias because an event is tied to a room ID, but an
        // alias might point to another room, e.g. after a room upgrade.
        let via = self.route().await?;
        Ok(self.room_id().matrix_event_uri_via(event_id, via))
    }

    /// Get the latest receipt of a user in this room.
    ///
    /// # Arguments
    ///
    /// - `receipt_type` - The type of receipt to get.
    /// - `receipt_thread` - The thread a receipt applies to.
    /// - `user_id` - The ID of the user.
    ///
    /// Returns the ID of the event on which the receipt applies and the
    /// receipt.
    pub async fn load_user_receipt(
        &self,
        receipt_type: ReceiptType,
        receipt_thread: &ReceiptThread,
        user_id: &UserId,
    ) -> Result<Option<(OwnedEventId, Receipt)>> {
        self.inner
            .load_user_receipt(receipt_type, receipt_thread, user_id)
            .await
            .map_err(Into::into)
    }

    /// Load the receipts for an event in this room from storage.
    ///
    /// # Arguments
    ///
    /// - `receipt_type` - The type of receipt to get.
    /// - `receipt_thread` - The thread a receipt applies to.
    /// - `event_id` - The ID of the event.
    ///
    /// Returns a list of IDs of users who have sent a receipt for the event and
    /// the corresponding receipts.
    pub async fn load_event_receipts(
        &self,
        receipt_type: ReceiptType,
        receipt_thread: &ReceiptThread,
        event_id: &EventId,
    ) -> Result<Vec<(OwnedUserId, Receipt)>> {
        self.inner
            .load_event_receipts(receipt_type, receipt_thread, event_id)
            .await
            .map_err(Into::into)
    }

    /// Get the push-condition context for this room.
    ///
    /// Returns `None` if some data couldn't be found. This should only happen
    /// in brand new rooms, while we process its state.
    pub async fn push_condition_room_ctx(&self) -> Result<Option<PushConditionRoomCtx>> {
        self.push_condition_room_ctx_internal(self.client.enabled_thread_subscriptions().await?)
            .await
    }

    /// Get the push-condition context for this room, with a choice to include
    /// thread subscriptions or not, based on the extra
    /// `with_threads_subscriptions` parameter.
    ///
    /// Returns `None` if some data couldn't be found. This should only happen
    /// in brand new rooms, while we process its state.
    pub(crate) async fn push_condition_room_ctx_internal(
        &self,
        with_threads_subscriptions: bool,
    ) -> Result<Option<PushConditionRoomCtx>> {
        let room_id = self.room_id();
        let user_id = self.own_user_id();
        let room_info = self.clone_info();
        let member_count = room_info.active_members_count();

        let user_display_name = if let Some(member) = self.get_member_no_sync(user_id).await? {
            member.name().to_owned()
        } else {
            // Some homeservers, like Continuwuity, never send our own member
            // event with sliding sync. The display name only matters for the
            // legacy display name mention rule, so use the localpart, as for a
            // member event without a display name.
            user_id.localpart().to_owned()
        };

        let power_levels = match self.power_levels().await {
            Ok(power_levels) => Some(power_levels.into()),
            Err(error) => {
                if matches!(room_info.state(), RoomState::Joined) {
                    // It's normal to not have the power levels in a non-joined
                    // room, so don't log the error if the room is not joined
                    error!("Could not compute power levels for push conditions: {error}");
                }
                None
            }
        };

        let mut ctx = assign!(PushConditionRoomCtx::new(
            room_id.to_owned(),
            UInt::new(member_count).unwrap_or(UInt::MAX),
            user_id.to_owned(),
            user_display_name,
        ),
        {
            power_levels,
        });

        if with_threads_subscriptions {
            let this = self.clone();
            ctx = ctx.with_has_thread_subscription_fn(move |event_id: &EventId| {
                let room = this.clone();
                Box::pin(async move {
                    if let Ok(maybe_sub) = room.load_or_fetch_thread_subscription(event_id).await {
                        maybe_sub.is_some()
                    } else {
                        false
                    }
                })
            });
        }

        Ok(Some(ctx))
    }

    /// Retrieves a [`PushContext`] that can be used to compute the push actions
    /// for events.
    pub async fn push_context(&self) -> Result<Option<PushContext>> {
        self.push_context_internal(self.client.enabled_thread_subscriptions().await?).await
    }

    /// Retrieves a [`PushContext`] that can be used to compute the push actions
    /// for events, with a choice to include thread subscriptions or not, based
    /// on the extra `with_threads_subscriptions` parameter.
    #[instrument(skip(self))]
    pub(crate) async fn push_context_internal(
        &self,
        with_threads_subscriptions: bool,
    ) -> Result<Option<PushContext>> {
        let Some(push_condition_room_ctx) =
            self.push_condition_room_ctx_internal(with_threads_subscriptions).await?
        else {
            debug!("Could not aggregate push context");
            return Ok(None);
        };
        let push_rules = self.client().account().push_rules().await?;
        Ok(Some(PushContext::new(push_condition_room_ctx, push_rules)))
    }

    /// Get the push actions for the given event with the current room state.
    ///
    /// Note that it is possible that no push action is returned because the
    /// current room state does not have all the required state events.
    pub async fn event_push_actions<T>(&self, event: &Raw<T>) -> Result<Option<Vec<Action>>> {
        if let Some(ctx) = self.push_context().await? {
            Ok(Some(ctx.for_event(event).await))
        } else {
            Ok(None)
        }
    }

    /// The membership details of the (latest) invite for the logged-in user in
    /// this room.
    pub async fn invite_details(&self) -> Result<Invite> {
        let state = self.state();

        if state != RoomState::Invited {
            return Err(Error::WrongRoomState(Box::new(WrongRoomState::new("Invited", state))));
        }

        let invitee = self
            .get_member_no_sync(self.own_user_id())
            .await?
            .ok_or_else(|| Error::UnknownError(Box::new(InvitationError::EventMissing)))?;
        // Changed for Dirac: only an invite names an inviter; a stale or
        // inconsistent own member event of another membership names nobody.
        if *invitee.membership() != ruma::events::room::member::MembershipState::Invite {
            return Err(Error::UnknownError(Box::new(InvitationError::NotAnInvite)));
        }
        let event = invitee.event();

        let inviter_id = event.sender().to_owned();
        let inviter = self.get_member_no_sync(&inviter_id).await?;

        Ok(Invite { invitee, inviter_id, inviter })
    }

    /// Get the membership details for the current user.
    ///
    /// Returns:
    ///     - If the user was present in the room, a
    ///       [`RoomMemberWithSenderInfo`] containing both the user info and the
    ///       member info of the sender of the `m.room.member` event.
    ///     - If the current user is not present, an error.
    pub async fn member_with_sender_info(
        &self,
        user_id: &UserId,
    ) -> Result<RoomMemberWithSenderInfo> {
        let Some(member) = self.get_member_no_sync(user_id).await? else {
            return Err(Error::InsufficientData);
        };

        let sender_member =
            if let Some(member) = self.get_member_no_sync(member.event().sender()).await? {
                // If the sender room member info is already available, return it
                Some(member)
            } else if self.are_members_synced() {
                // The room members are synced and we couldn't find the sender info
                None
            } else if self.sync_members().await.is_ok() {
                // Try getting the sender room member info again after syncing
                self.get_member_no_sync(member.event().sender()).await?
            } else {
                None
            };

        Ok(RoomMemberWithSenderInfo { room_member: member, sender_info: sender_member })
    }

    /// Forget this room.
    ///
    /// This communicates to the homeserver that it should forget the room.
    ///
    /// Only left or banned-from rooms can be forgotten.
    pub async fn forget(&self) -> Result<()> {
        let state = self.state();
        match state {
            RoomState::Joined | RoomState::Invited | RoomState::Knocked => {
                return Err(Error::WrongRoomState(Box::new(WrongRoomState::new(
                    "Left / Banned",
                    state,
                ))));
            }
            RoomState::Left | RoomState::Banned => {}
        }

        let room_id = self.room_id();
        let was_direct = self.inner.direct_targets_length() != 0;

        // Changed for Dirac: what this room's record says of its encryption
        // goes with it; a room seen encrypted stays required to be, also if
        // the account joins it again.
        if self.inner.encryption_ever_seen() {
            self.client.require_room_encryption(room_id).await?;
        }

        // A sync result that changes the membership while the forget is on its
        // way may be newer than the forget.
        let ticket = self.client.own_membership_ticket();
        let request = forget_room::v3::Request::new(room_id.to_owned());
        let _response = self.client.send(request).await?;

        if !self.client.base_client().forget_room_since(room_id, ticket).await? {
            // Kept as the sync left it, in doubt: it is forgotten once the
            // homeserver says the account is not in it (see
            // `Self::settle_own_membership`).
            return Ok(());
        }

        // If it was a DM, remove the room from the `m.direct` global account
        // data.
        if was_direct && let Err(e) = self.set_is_direct(false).await {
            // It is not important whether we managed to remove the room, it
            // will not have any consequences, so just log the error.
            warn!(?room_id, "failed to remove room from m.direct account data: {e}");
        }

        if let Some(event_cache) = self.client.event_cache() {
            event_cache.forget_room(room_id).await?;
        }

        Ok(())
    }

    /// Applies what the homeserver said of the account's membership of this
    /// room, asked after `ticket` was taken, as the truth, unless the
    /// membership changed since or `still_valid` says no. See
    /// [`BaseClient::settle_own_membership`] and
    /// [`Client::ask_own_membership`].
    ///
    /// [`BaseClient::settle_own_membership`]: matrix_sdk_base::BaseClient::settle_own_membership
    pub async fn settle_own_membership(
        &self,
        ticket: matrix_sdk_base::MembershipTicket,
        said: matrix_sdk_base::ServerMembership,
        still_valid: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let settled = self
            .client
            .base_client()
            .settle_own_membership(&self.inner, ticket, said, still_valid)
            .await?;
        // Changed for Dirac: a room the answer says the account is out of
        // takes its media out of the media store, as a leave does.
        if settled && matches!(self.state(), RoomState::Left | RoomState::Banned) {
            self.forget_media_of_left_room().await;
        }
        // A room the answer forgot goes from the event cache too, as a
        // forget's does.
        if settled
            && self.client.get_room(self.room_id()).is_none()
            && let Some(event_cache) = self.client.event_cache()
        {
            event_cache.forget_room(self.room_id()).await?;
        }
        Ok(settled)
    }

    /// Changed for Dirac: see [`EventCache::forget_media_of_room`]. A failure
    /// is logged: the media store's own retention removes what stays.
    async fn forget_media_of_left_room(&self) {
        if let Some(event_cache) = self.client.event_cache()
            && let Err(error) = event_cache.forget_media_of_room(self.room_id()).await
        {
            warn!(room_id = %self.room_id(), %error, "could not remove the media of a room left");
        }
    }

    fn ensure_room_joined(&self) -> Result<()> {
        let state = self.state();
        if state == RoomState::Joined {
            Ok(())
        } else {
            Err(Error::WrongRoomState(Box::new(WrongRoomState::new("Joined", state))))
        }
    }

    /// Get the notification mode.
    pub async fn notification_mode(&self) -> Option<RoomNotificationMode> {
        if !matches!(self.state(), RoomState::Joined) {
            return None;
        }

        let notification_settings = self.client().notification_settings().await;

        // Get the user-defined mode if available
        let notification_mode =
            notification_settings.get_user_defined_room_notification_mode(self.room_id()).await;

        if notification_mode.is_some() {
            notification_mode
        } else if let Ok(is_encrypted) =
            self.latest_encryption_state().await.map(|state| state.is_encrypted())
        {
            // Otherwise, if encrypted status is available, get the default mode
            // for this type of room. From the point of view of notification
            // settings, a `one-to-one` room is one that involves exactly two
            // people.
            let is_one_to_one = IsOneToOne::from(self.active_members_count() == 2);
            let default_mode = notification_settings
                .get_default_room_notification_mode(IsEncrypted::from(is_encrypted), is_one_to_one)
                .await;
            Some(default_mode)
        } else {
            None
        }
    }

    /// Get the user-defined notification mode.
    ///
    /// The result is cached for fast and non-async call. To read the cached
    /// result, use
    /// [`matrix_sdk_base::Room::cached_user_defined_notification_mode`].
    // Note for maintainers:
    //
    // The fact the result is cached is an important property. If you change
    // that in the future, please review all calls to this method.
    pub async fn user_defined_notification_mode(&self) -> Option<RoomNotificationMode> {
        if !matches!(self.state(), RoomState::Joined) {
            return None;
        }

        let notification_settings = self.client().notification_settings().await;

        // Get the user-defined mode if available.
        let mode =
            notification_settings.get_user_defined_room_notification_mode(self.room_id()).await;

        if let Some(mode) = mode {
            self.update_cached_user_defined_notification_mode(mode);
        }

        mode
    }

    /// Report an event as inappropriate to the homeserver's administrator.
    ///
    /// # Arguments
    ///
    /// - `event_id` - The ID of the event to report.
    /// - `score` - The score to rate this content.
    /// - `reason` - The reason the content is being reported.
    ///
    /// # Errors
    ///
    /// Returns an error if the room is not joined or if an error occurs with
    /// the request.
    pub async fn report_content(
        &self,
        event_id: OwnedEventId,
        reason: Option<String>,
    ) -> Result<report_content::v3::Response> {
        let state = self.state();
        if state != RoomState::Joined {
            return Err(Error::WrongRoomState(Box::new(WrongRoomState::new("Joined", state))));
        }

        let request = assign!(
            report_content::v3::Request::new(
                self.inner.room_id().to_owned(),
                event_id,
            ), {
                reason: reason
            }
        );
        Ok(self.client.send(request).await?)
    }

    /// Reports a room as inappropriate to the server. The caller is not
    /// required to be joined to the room to report it.
    ///
    /// # Arguments
    ///
    /// - `reason` - The reason the room is being reported.
    ///
    /// # Errors
    ///
    /// Returns an error if the room is not found or on rate limit
    pub async fn report_room(&self, reason: String) -> Result<report_room::v3::Response> {
        let request = report_room::v3::Request::new(self.inner.room_id().to_owned(), reason);

        Ok(self.client.send(request).await?)
    }

    /// Set a flag on the room to indicate that the user has explicitly marked
    /// it as (un)read.
    ///
    /// This is a no-op if [`BaseRoom::is_marked_unread()`] returns the same
    /// value as `unread`.
    pub async fn set_unread_flag(&self, unread: bool) -> Result<()> {
        if self.is_marked_unread() == unread {
            // The request is not necessary.
            return Ok(());
        }

        let user_id = self.client.user_id().ok_or(Error::AuthenticationRequired)?;

        let content = MarkedUnreadEventContent::new(unread);

        let request = set_room_account_data::v3::Request::new(
            user_id.to_owned(),
            self.inner.room_id().to_owned(),
            &content,
        )?;

        self.client.send(request).await?;
        Ok(())
    }

    /// Get the beacon information event in the room for the `user_id`.
    ///
    /// # Errors
    ///
    /// Returns an error if the event is redacted, stripped, not found or could
    /// not be deserialized.
    pub(crate) async fn get_user_beacon_info(
        &self,
        user_id: &UserId,
    ) -> Result<OriginalSyncStateEvent<BeaconInfoEventContent>, BeaconError> {
        let raw_event = self
            .get_state_event_static_for_key::<BeaconInfoEventContent, _>(user_id)
            .await?
            .ok_or(BeaconError::NotFound)?;

        match raw_event.deserialize()? {
            SyncOrStrippedState::Sync(SyncStateEvent::Original(beacon_info)) => Ok(beacon_info),
            SyncOrStrippedState::Sync(SyncStateEvent::Redacted(_)) => Err(BeaconError::Redacted),
            SyncOrStrippedState::Stripped(_) => Err(BeaconError::Stripped),
        }
    }

    /// Start sharing live location in the room.
    ///
    /// # Arguments
    ///
    /// - `duration_millis` - The duration for which the live location is
    ///   shared, in milliseconds.
    /// - `description` - An optional description for the live location share.
    ///
    /// # Errors
    ///
    /// Returns an error if the room is not joined or if the state event could
    /// not be sent.
    pub async fn start_live_location_share(
        &self,
        duration_millis: u64,
        description: Option<String>,
    ) -> Result<send_state_event::v3::Response> {
        self.ensure_room_joined()?;

        self.send_state_event_for_key(
            self.own_user_id(),
            BeaconInfoEventContent::new(
                description,
                Duration::from_millis(duration_millis),
                true,
                None,
            ),
        )
        .await
    }

    /// Stop sharing live location in the room.
    ///
    /// # Errors
    ///
    /// Returns an error if the room is not joined, if the beacon information is
    /// redacted or stripped, if the state event is not found, or if the
    /// existing beacon is no longer live.
    pub async fn stop_live_location_share(
        &self,
    ) -> Result<send_state_event::v3::Response, BeaconError> {
        self.ensure_room_joined()?;

        let mut beacon_info_event = self.get_user_beacon_info(self.own_user_id()).await?;

        if beacon_info_event.content.live {
            beacon_info_event.content.stop();
            Ok(self.send_state_event_for_key(self.own_user_id(), beacon_info_event.content).await?)
        } else {
            Err(BeaconError::NotLive)
        }
    }

    /// Send a location beacon event in the current room.
    ///
    /// # Arguments
    ///
    /// - `geo_uri` - The geo URI of the location beacon.
    ///
    /// # Errors
    ///
    /// Returns an error if the room is not joined, if the beacon information is
    /// redacted or stripped, if the location share is no longer live, or if the
    /// state event is not found.
    pub async fn send_location_beacon(
        &self,
        geo_uri: String,
    ) -> Result<send_message_event::v3::Response, BeaconError> {
        self.ensure_room_joined()?;

        let beacon_info_event = self.get_user_beacon_info(self.own_user_id()).await?;

        if beacon_info_event.content.is_live() {
            let content = BeaconEventContent::new(beacon_info_event.event_id, geo_uri, None);
            Ok(self
                .send(content)
                .with_request_config(RequestConfig::new().retry_limit(6))
                .await?
                .response)
        } else {
            Err(BeaconError::NotLive)
        }
    }

    /// Store the given `ComposerDraft` in the state store using the current
    /// room id and optional thread root id as identifier.
    pub async fn save_composer_draft(
        &self,
        draft: ComposerDraft,
        thread_root: Option<&EventId>,
    ) -> Result<()> {
        self.client
            .state_store()
            .set_kv_data(
                StateStoreDataKey::ComposerDraft(self.room_id(), thread_root),
                StateStoreDataValue::ComposerDraft(draft),
            )
            .await?;
        Ok(())
    }

    /// Retrieve the `ComposerDraft` stored in the state store for this room and
    /// given thread, if any.
    pub async fn load_composer_draft(
        &self,
        thread_root: Option<&EventId>,
    ) -> Result<Option<ComposerDraft>> {
        let data = self
            .client
            .state_store()
            .get_kv_data(StateStoreDataKey::ComposerDraft(self.room_id(), thread_root))
            .await?;
        Ok(data.and_then(|d| d.into_composer_draft()))
    }

    /// Remove the `ComposerDraft` stored in the state store for this room and
    /// given thread, if any.
    pub async fn clear_composer_draft(&self, thread_root: Option<&EventId>) -> Result<()> {
        self.client
            .state_store()
            .remove_kv_data(StateStoreDataKey::ComposerDraft(self.room_id(), thread_root))
            .await?;
        Ok(())
    }

    /// Load pinned state events for a room from the `/state` endpoint in the
    /// home server.
    pub async fn load_pinned_events(&self) -> Result<Option<Vec<OwnedEventId>>> {
        let response = self
            .client
            .send(get_state_event_for_key::v3::Request::new(
                self.room_id().to_owned(),
                StateEventType::RoomPinnedEvents,
                "".to_owned(),
            ))
            .await;

        match response {
            Ok(response) => Ok(Some(
                response
                    .into_content()
                    .deserialize_as_unchecked::<RoomPinnedEventsEventContent>()?
                    .pinned,
            )),
            Err(http_error) => match http_error.as_client_api_error() {
                Some(error) if error.status_code == StatusCode::NOT_FOUND => Ok(None),
                _ => Err(http_error.into()),
            },
        }
    }

    /// Subscribe to knock requests in this `Room`.
    ///
    /// The current requests to join the room will be emitted immediately when
    /// subscribing.
    ///
    /// A new set of knock requests will be emitted whenever:
    ///
    /// - A new member event is received.
    /// - A knock request is marked as seen.
    /// - A sync is gappy (limited), so room membership information may be
    ///   outdated.
    ///
    /// Returns both a stream of knock requests and a handle for a task that
    /// will clean up the seen knock request ids when possible.
    pub async fn subscribe_to_knock_requests(
        &self,
    ) -> Result<(impl Stream<Item = Vec<KnockRequest>> + use<>, JoinHandle<()>)> {
        let this = Arc::new(self.clone());

        let room_member_events_observer =
            self.client.observe_room_events::<SyncRoomMemberEvent, (Client, Room)>(this.room_id());

        let current_seen_ids = self.get_seen_knock_request_ids().await?;
        let mut seen_request_ids_stream = self
            .seen_knock_request_ids_map
            .subscribe()
            .await
            .map(|values| values.unwrap_or_default());

        let mut room_info_stream = self.subscribe_info();

        // Spawn a task that will clean up the seen knock request ids when
        // updated room members are received
        let clear_seen_ids_handle = spawn({
            let this = self.clone();
            async move {
                let mut member_updates_stream = this.room_member_updates_sender.subscribe();
                // Changed for Dirac: missed updates are updates as well, not the
                // end of the channel.
                while !matches!(
                    member_updates_stream.recv().await,
                    Err(broadcast::error::RecvError::Closed)
                ) {
                    // If room members were updated, try to remove outdated seen
                    // knock request ids
                    if let Err(err) = this.remove_outdated_seen_knock_requests_ids().await {
                        warn!("Failed to remove seen knock requests: {err}")
                    }
                }
            }
        });

        let combined_stream = stream! {
            // Emit current requests to join
            match this.get_current_join_requests(&current_seen_ids).await {
                Ok(initial_requests) => yield initial_requests,
                Err(err) => warn!("Failed to get initial requests to join: {err}")
            }

            let mut requests_stream = room_member_events_observer.subscribe();
            let mut seen_ids = current_seen_ids.clone();

            loop {
                // This is equivalent to a combine stream operation, triggering
                // a new emission when any of the branches changes
                tokio::select! {
                    Some((event, _)) = requests_stream.next() => {
                        if let Some(event) = event.as_original() {
                            // If we can calculate the membership change, try to emit only when needed
                            let emit = if event.prev_content().is_some() {
                                matches!(event.membership_change(),
                                    MembershipChange::Banned |
                                    MembershipChange::Knocked |
                                    MembershipChange::KnockAccepted |
                                    MembershipChange::KnockDenied |
                                    MembershipChange::KnockRetracted
                                )
                            } else {
                                // If we can't calculate the membership change,
                                // assume we need to emit updated values
                                true
                            };

                            if emit {
                                match this.get_current_join_requests(&seen_ids).await {
                                    Ok(requests) => yield requests,
                                    Err(err) => {
                                        warn!("Failed to get updated knock requests on new member event: {err}")
                                    }
                                }
                            }
                        }
                    }

                    Some(new_seen_ids) = seen_request_ids_stream.next() => {
                        // Update the current seen ids
                        seen_ids = new_seen_ids;

                        // If seen requests have changed we need to recalculate
                        // all the knock requests
                        match this.get_current_join_requests(&seen_ids).await {
                            Ok(requests) => yield requests,
                            Err(err) => {
                                warn!("Failed to get updated knock requests on seen ids changed: {err}")
                            }
                        }
                    }

                    Some(room_info) = room_info_stream.next() => {
                        // We need to emit new items when we may have missing
                        // room members: this usually happens after a gappy
                        // (limited) sync
                        if !room_info.are_members_synced() {
                            match this.get_current_join_requests(&seen_ids).await {
                                Ok(requests) => yield requests,
                                Err(err) => {
                                    warn!("Failed to get updated knock requests on gappy (limited) sync: {err}")
                                }
                            }
                        }
                    }
                    // If the streams in all branches are closed, stop the loop
                    else => break,
                }
            }
        };

        Ok((combined_stream, clear_seen_ids_handle))
    }

    async fn get_current_join_requests(
        &self,
        seen_request_ids: &BTreeMap<OwnedEventId, OwnedUserId>,
    ) -> Result<Vec<KnockRequest>> {
        Ok(self
            .members(RoomMemberships::KNOCK)
            .await?
            .into_iter()
            .filter_map(|member| {
                let event_id = member.event().event_id()?;
                Some(KnockRequest::new(
                    self,
                    event_id,
                    member.event().timestamp(),
                    KnockRequestMemberInfo::from_member(&member),
                    seen_request_ids.contains_key(event_id),
                ))
            })
            .collect())
    }

    /// Compute the effective message retention policy for this room.
    ///
    /// Gets the server's retention configuration from the client's cache and
    /// applies the MSC1763 algorithm. Use
    /// [`Self::effective_retention_with_server_config`] to supply a
    /// pre-fetched server config instead.
    ///
    /// # Arguments
    ///
    /// * `can_refresh_global_configuration` - Whether the server's retention
    ///   configuration can be fetched from the homeserver if the cached value
    ///   is missing or has expired, see [`Client::retention_configuration`]. If
    ///   this is `false`, no request is made and the cached value is used even
    ///   if it has expired.
    ///
    /// Returns `Ok(None)` if the homeserver does not implement MSC1763. A
    /// homeserver that does not implement this endpoint also does not purge
    /// events on its own, so we don't apply retention limits locally.
    ///
    /// Also returns `Ok(None)` if `can_refresh_global_configuration` is
    /// `false` and the server's retention configuration was never fetched,
    /// since we can't know whether the homeserver supports MSC1763.
    ///
    /// See
    /// [MSC1763](https://github.com/matrix-org/matrix-spec-proposals/pull/1763)
    /// for more info.
    pub async fn effective_retention(
        &self,
        can_refresh_global_configuration: bool,
    ) -> Result<Option<RoomRetentionEventContent>> {
        let config = if can_refresh_global_configuration {
            self.client.retention_configuration().await?
        } else {
            self.client.inner.caches.retention_configuration.get().map(|config| config.into_data())
        };

        let Some(config) = config else {
            debug!(
                room_id = ?self.room_id(),
                "The MSC1763 retention configuration is not available (not supported by the \
                 homeserver, or never fetched); treating this room as having no effective \
                 retention policy"
            );
            return Ok(None);
        };

        Ok(self.effective_retention_with_server_config(&config))
    }

    /// Compute the effective message retention policy for this room using a
    /// pre-fetched server configuration.
    ///
    /// Applies the MSC1763 algorithm, combining the server's configuration with
    /// the room's own `m.room.retention` state event:
    ///
    /// 1. If the server defines a per-room override for this room, use it.
    /// 2. Else if the room has no retention state event, return the server's
    ///    default policy (`"*"`), or `None` if absent.
    /// 3. Else return the room's state event clamped to the server's limits.
    ///
    /// Prefer this over [`Self::effective_retention`] when computing the policy
    /// for multiple rooms in the same pass, to avoid redundant network calls.
    ///
    /// See
    /// [MSC1763](https://github.com/matrix-org/matrix-spec-proposals/pull/1763)
    /// for more info.
    pub fn effective_retention_with_server_config(
        &self,
        config: &get_retention_configuration::msc1763::Response,
    ) -> Option<RoomRetentionEventContent> {
        use ruma::api::client::retention::{
            RoomIdOrAllRooms, get_retention_configuration::msc1763::LifetimeLimits,
        };

        fn clamp(value: Option<Duration>, limits: &Option<LifetimeLimits>) -> Option<Duration> {
            // No limit for this property: per MSC1763, use the room's value
            // as-is, whether it has a value or not
            let Some(limits) = limits else { return value };
            let Some(value) = value else {
                // A value is not set, fall back to the minimum limit (which may
                // itself be absent, yielding an unbounded result).
                return limits.min();
            };
            // The limit exists, clamp to limits
            let min = limits.min().unwrap_or(Duration::ZERO);
            let max = limits.max().unwrap_or(Duration::MAX);
            Some(value.clamp(min, max))
        }

        // 1. Server per-room override takes precedence.
        if let Some(policy) =
            config.policies.get(&RoomIdOrAllRooms::RoomId(self.room_id().to_owned()))
        {
            return Some(policy.clone());
        }

        // 2. No room state event → fall back to server default or nothing.
        let Some(room_policy) = self.retention() else {
            return config.policies.get(&RoomIdOrAllRooms::AllRooms).cloned();
        };

        // 3. Clamp room policy by server limits.
        let max_lifetime = clamp(room_policy.max_lifetime(), &config.limits.max_lifetime);
        let min_lifetime = clamp(room_policy.min_lifetime(), &config.limits.min_lifetime);

        // The two bounds are clamped independently against separate limits, so
        // they can still conflict (min_lifetime > max_lifetime). MSC1763 treats
        // `max_lifetime` as a MUST (mandatory purge deadline) and
        // `min_lifetime` as a SHOULD (retention floor), so we should honor the
        // `max_lifetime` as having a greater priority and cap `min_lifetime` as
        // such, in the event of this overlap.
        let min_lifetime = min_lifetime.map(|min| {
            let Some(max) = max_lifetime else { return min };
            if min > max {
                warn!(
                    room_id = ?self.room_id(),
                    ?min, ?max,
                    "Retention min_lifetime exceeds max_lifetime after clamping to server limits; \
                     capping min_lifetime to max_lifetime"
                );
                max
            } else {
                min
            }
        });

        match (max_lifetime, min_lifetime) {
            (Some(max), Some(min)) => RoomRetentionEventContent::from_range(min..=max),
            (Some(max), None) => RoomRetentionEventContent::new().at_most(max),
            (None, Some(min)) => RoomRetentionEventContent::new().at_least(min),
            (None, None) => Some(RoomRetentionEventContent::new()),
        }
    }

    /// Subscribe to changes of the effective message retention policy for this
    /// room.
    ///
    /// The returned stream first yields the current effective retention
    /// policy, as [`Self::effective_retention`] would compute it with
    /// `can_refresh_global_configuration` set to `false`. Then it yields a new
    /// value whenever it changes, either because the cached server retention
    /// configuration was updated (see
    /// [`Client::subscribe_to_retention_configuration`]) or because the room's
    /// `m.room.retention` state event changed.
    ///
    /// This never makes a request to the homeserver: use
    /// [`Client::fetch_retention_configuration`] or
    /// [`Client::retention_configuration`] to refresh the cached server
    /// configuration. `None` is yielded while the server configuration was
    /// never fetched, since we can't know whether the homeserver supports
    /// MSC1763.
    ///
    /// See
    /// [MSC1763](https://github.com/matrix-org/matrix-spec-proposals/pull/1763)
    /// for more info.
    pub fn subscribe_to_effective_retention(
        &self,
    ) -> impl Stream<Item = Option<RoomRetentionEventContent>> + use<> {
        let room = self.clone();
        // Subscribe before computing the initial value, so no change is missed.
        let mut updates = futures_stream::select(
            self.client.subscribe_to_retention_configuration().map(|_| ()),
            self.subscribe_info().map(|_| ()),
        );

        let compute = move || {
            room.client
                .inner
                .caches
                .retention_configuration
                .get()
                .and_then(|config| room.effective_retention_with_server_config(config.data()))
        };
        // `RoomRetentionEventContent` doesn't implement `PartialEq`.
        let key = |retention: &Option<RoomRetentionEventContent>| {
            retention.as_ref().map(|r| (r.min_lifetime(), r.max_lifetime()))
        };

        stream! {
            let mut current = compute();
            yield current.clone();

            // The room info changes for many reasons unrelated to retention, so
            // only yield actual changes of the effective retention.
            while updates.next().await.is_some() {
                let new = compute();
                if key(&new) != key(&current) {
                    current = new;
                    yield current.clone();
                }
            }
        }
    }

    /// Access the room settings related to privacy and visibility.
    pub fn privacy_settings(&self) -> RoomPrivacySettings<'_> {
        RoomPrivacySettings::new(&self.inner, &self.client)
    }

    /// Retrieve a list of all the threads for the current room.
    ///
    /// Since this client-server API is paginated, the return type may include a
    /// token used to resuming back-pagination into the list of results, in
    /// [`ThreadRoots::prev_batch_token`]. This token can be fed back into
    /// [`ListThreadsOptions::from`] to continue the pagination from the
    /// previous position.
    pub async fn list_threads(&self, opts: ListThreadsOptions) -> Result<ThreadRoots> {
        let request = opts.into_request(self.room_id());

        // Dirac: the roots' redaction targets, their bundled latest events'
        // included, are kept before they are returned.
        let replay = self.redaction_replay(&request).await;
        let intent = self.begin_redaction_capture("threads", replay).await?;
        let mut targets = BTreeSet::new();
        let fetched = async {
            let response = self.client.send(request).await?;
            let rules = self.redaction_rules();
            for event in &response.chunk {
                targets_of_json(event.json(), &rules, &mut targets);
            }
            self.keep_redaction_targets_early(&targets).await?;

            let push_ctx = self.push_context().await?;
            let chunk = join_all(
                response.chunk.into_iter().map(|ev| self.try_decrypt_event(ev, push_ctx.as_ref())),
            )
            .await;
            targets.extend(targets_of_events(&chunk, &rules));

            Ok(ThreadRoots { chunk, prev_batch_token: response.next_batch })
        }
        .await;
        self.finish_redaction_capture(intent, targets).await?;
        fetched
    }

    /// Retrieve a list of relations for the given event, according to the given
    /// options, using the network.
    ///
    /// Since this client-server API is paginated, the return type may include a
    /// token used to resuming back-pagination into the list of results, in
    /// [`Relations::prev_batch_token`]. This token can be fed back into
    /// [`RelationsOptions::from`] to continue the pagination from the previous
    /// position.
    ///
    /// **Note**: if [`RelationsOptions::from`] is set for a subsequent request,
    /// then it must be used with the same
    /// [`RelationsOptions::include_relations`] value as the request that
    /// returns the `from` token, otherwise the server behavior is undefined.
    pub async fn relations(
        &self,
        event_id: OwnedEventId,
        opts: RelationsOptions,
    ) -> Result<Relations> {
        opts.send(self, event_id, None).await
    }

    /// Changed for Dirac: [`Room::relations`], asked for as `config` says
    /// rather than as the client's requests are.
    pub async fn relations_with_config(
        &self,
        event_id: OwnedEventId,
        opts: RelationsOptions,
        config: RequestConfig,
    ) -> Result<Relations> {
        opts.send(self, event_id, Some(config)).await
    }

    /// Subscribe to a given thread in this room.
    ///
    /// This will subscribe the user to the thread, so that they will receive
    /// notifications for that thread specifically.
    ///
    /// # Arguments
    ///
    /// - `thread_root`: The ID of the thread root event to subscribe to.
    /// - `automatic`: Whether the subscription was made automatically by a
    ///   client, not by manual user choice. If set, must include the latest
    ///   event ID that's known in the thread and that is causing the automatic
    ///   subscription. If unset (i.e. we're now subscribing manually) and there
    ///   was a previous automatic subscription, the subscription will be
    ///   overridden to a manual one instead.
    ///
    /// # Returns
    ///
    /// - A 404 error if the event isn't known, or isn't a thread root.
    /// - An `Ok` result if the subscription was successful, or if the server
    ///   skipped an automatic subscription (as the user unsubscribed from the
    ///   thread after the event causing the automatic subscription).
    #[instrument(skip(self), fields(room_id = %self.room_id()))]
    pub async fn subscribe_thread(
        &self,
        thread_root: OwnedEventId,
        automatic: Option<OwnedEventId>,
    ) -> Result<()> {
        let is_automatic = automatic.is_some();

        match self
            .client
            .send(subscribe_thread::msc4306::Request::new(
                self.room_id().to_owned(),
                thread_root.clone(),
                automatic,
            ))
            .await
        {
            Ok(_response) => {
                trace!("Server acknowledged the thread subscription; saving in db");

                // Immediately save the result into the database.
                self.client
                    .state_store()
                    .upsert_thread_subscriptions(vec![(
                        self.room_id(),
                        &thread_root,
                        StoredThreadSubscription {
                            status: ThreadSubscriptionStatus::Subscribed {
                                automatic: is_automatic,
                            },
                            bump_stamp: None,
                        },
                    )])
                    .await?;

                Ok(())
            }

            Err(err) => {
                if let Some(ErrorKind::ConflictingUnsubscription) = err.client_api_error_kind() {
                    // In this case: the server indicates that the user
                    // unsubscribed _after_ the event ID we've used in an
                    // automatic subscription; don't save the subscription state
                    // in the database, as the previous one should be more
                    // correct.
                    trace!("Thread subscription skipped: {err}");
                    Ok(())
                } else {
                    // Forward the error to the caller.
                    Err(err.into())
                }
            }
        }
    }

    /// Subscribe to a thread if needed, based on a current subscription to it.
    ///
    /// This is like [`Self::subscribe_thread`], but it first checks if the user
    /// has already subscribed to a thread, so as to minimize sending
    /// unnecessary subscriptions which would be ignored by the server.
    pub async fn subscribe_thread_if_needed(
        &self,
        thread_root: &EventId,
        automatic: Option<OwnedEventId>,
    ) -> Result<()> {
        if let Some(prev_sub) = self.load_or_fetch_thread_subscription(thread_root).await? {
            // If we have a previous subscription, we should only send the new
            // one if it's manual and the previous one was automatic.
            if !prev_sub.automatic || automatic.is_some() {
                // Either we had already a manual subscription, or we had an
                // automatic one and the new one is automatic too: nothing to
                // do!
                return Ok(());
            }
        }
        self.subscribe_thread(thread_root.to_owned(), automatic).await
    }

    /// Unsubscribe from a given thread in this room.
    ///
    /// # Arguments
    ///
    /// - `thread_root`: The ID of the thread root event to unsubscribe to.
    ///
    /// # Returns
    ///
    /// - An `Ok` result if the unsubscription was successful, or the thread was
    ///   already unsubscribed.
    /// - A 404 error if the event isn't known, or isn't a thread root.
    #[instrument(skip(self), fields(room_id = %self.room_id()))]
    pub async fn unsubscribe_thread(&self, thread_root: OwnedEventId) -> Result<()> {
        self.client
            .send(unsubscribe_thread::msc4306::Request::new(
                self.room_id().to_owned(),
                thread_root.clone(),
            ))
            .await?;

        trace!("Server acknowledged the thread subscription removal; removed it from db too");

        // Immediately save the result into the database.
        self.client
            .state_store()
            .upsert_thread_subscriptions(vec![(
                self.room_id(),
                &thread_root,
                StoredThreadSubscription {
                    status: ThreadSubscriptionStatus::Unsubscribed,
                    bump_stamp: None,
                },
            )])
            .await?;

        Ok(())
    }

    /// Return the current thread subscription for the given thread root in this
    /// room.
    ///
    /// # Arguments
    ///
    /// - `thread_root`: The ID of the thread root event to get the subscription
    ///   for.
    ///
    /// # Returns
    ///
    /// - An `Ok` result with `Some(ThreadSubscription)` if we have some
    ///   subscription information.
    /// - An `Ok` result with `None` if the subscription does not exist, or the
    ///   event couldn't be found, or the event isn't a thread.
    /// - An error if the request fails for any other reason, such as a network
    ///   error.
    #[instrument(skip(self), fields(room_id = %self.room_id()))]
    pub async fn fetch_thread_subscription(
        &self,
        thread_root: OwnedEventId,
    ) -> Result<Option<ThreadSubscription>> {
        let result = self
            .client
            .send(get_thread_subscription::msc4306::Request::new(
                self.room_id().to_owned(),
                thread_root.clone(),
            ))
            .await;

        let subscription = match result {
            Ok(response) => Some(ThreadSubscription { automatic: response.automatic }),
            Err(http_error) => match http_error.as_client_api_error() {
                Some(error) if error.status_code == StatusCode::NOT_FOUND => None,
                _ => return Err(http_error.into()),
            },
        };

        // Keep the database in sync.
        if let Some(sub) = &subscription {
            self.client
                .state_store()
                .upsert_thread_subscriptions(vec![(
                    self.room_id(),
                    &thread_root,
                    StoredThreadSubscription {
                        status: ThreadSubscriptionStatus::Subscribed { automatic: sub.automatic },
                        bump_stamp: None,
                    },
                )])
                .await?;
        } else {
            // If the subscription was not found, remove it from the database.
            self.client
                .state_store()
                .remove_thread_subscription(self.room_id(), &thread_root)
                .await?;
        }

        Ok(subscription)
    }

    /// Return the current thread subscription for the given thread root in this
    /// room, by getting it from storage if possible, or fetching it from
    /// network otherwise.
    ///
    /// See also [`Self::fetch_thread_subscription`] for the exact semantics of
    /// this method.
    pub async fn load_or_fetch_thread_subscription(
        &self,
        thread_root: &EventId,
    ) -> Result<Option<ThreadSubscription>> {
        // If the thread subscriptions list is outdated, fetch from the server.
        if self.client.thread_subscription_catchup().is_outdated() {
            return self.fetch_thread_subscription(thread_root.to_owned()).await;
        }

        // Otherwise, we can rely on the store information.
        Ok(self
            .client
            .state_store()
            .load_thread_subscription(self.room_id(), thread_root)
            .await
            .map(|maybe_sub| {
                maybe_sub.and_then(|stored| match stored.status {
                    ThreadSubscriptionStatus::Unsubscribed => None,
                    ThreadSubscriptionStatus::Subscribed { automatic } => {
                        Some(ThreadSubscription { automatic })
                    }
                })
            })?)
    }

    /// Adds a new pinned event by sending an updated `m.room.pinned_events`
    /// event containing the new event id.
    ///
    /// This method will first try to get the pinned events from the current
    /// room's state and if it fails to do so it'll try to load them from the
    /// homeserver.
    ///
    /// Returns `true` if we pinned the event, `false` if the event was already
    /// pinned.
    pub async fn pin_event(&self, event_id: &EventId) -> Result<bool> {
        let mut pinned_event_ids = if let Some(event_ids) = self.pinned_event_ids() {
            event_ids
        } else {
            self.load_pinned_events().await?.unwrap_or_default()
        };
        let event_id = event_id.to_owned();
        if pinned_event_ids.contains(&event_id) {
            Ok(false)
        } else {
            pinned_event_ids.push(event_id);
            let content = RoomPinnedEventsEventContent::new(pinned_event_ids);
            self.send_state_event(content).await?;
            Ok(true)
        }
    }

    /// Removes a pinned event by sending an updated `m.room.pinned_events`
    /// event without the event id we want to remove.
    ///
    /// This method will first try to get the pinned events from the current
    /// room's state and if it fails to do so it'll try to load them from the
    /// homeserver.
    ///
    /// Returns `true` if we unpinned the event, `false` if the event wasn't
    /// pinned before.
    pub async fn unpin_event(&self, event_id: &EventId) -> Result<bool> {
        let mut pinned_event_ids = if let Some(event_ids) = self.pinned_event_ids() {
            event_ids
        } else {
            self.load_pinned_events().await?.unwrap_or_default()
        };
        let event_id = event_id.to_owned();
        if let Some(idx) = pinned_event_ids.iter().position(|e| *e == *event_id) {
            pinned_event_ids.remove(idx);
            let content = RoomPinnedEventsEventContent::new(pinned_event_ids);
            self.send_state_event(content).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Computes if the current room is a DM, stores the loaded values, and then
    /// returns the result.
    pub async fn compute_is_dm(&self) -> Result<bool> {
        Ok(self.inner.compute_is_dm(self.client.dm_room_definition()).await?)
    }

    /// Checks if the current room is a DM in a synchronous way, without
    /// actually checking any local stores. Note this can be either a cached or
    /// an approximate value, since some important data may be unavailable and
    /// we may need to make some assumptions.
    pub fn is_dm(&self) -> bool {
        // Note: this value may be wrong for invited rooms.
        let is_direct = self.direct_targets_length() == 1;
        match self.client.dm_room_definition() {
            DmRoomDefinition::MatrixSpec => {
                // If there is a single target, it's a DM.
                is_direct
            }
            DmRoomDefinition::TwoMembers => {
                // If there is a single target and at most 2 active members,
                // it's a DM. Try getting the calculated active service members
                // count from the room info.
                let active_service_member_count =
                    self.active_service_members_count().unwrap_or_else(|| {
                        // Otherwise just use an approximated value based on the
                        // service members count.
                        self.service_members().map(|members| members.len()).unwrap_or_default()
                            as u64
                    });
                let has_at_most_two_active_members =
                    self.active_members_count().saturating_sub(active_service_member_count) <= 2;
                is_direct && has_at_most_two_active_members
            }
        }
    }
}

#[cfg(feature = "e2e-encryption")]
impl RoomIdentityProvider for Room {
    fn is_member<'a>(&'a self, user_id: &'a UserId) -> BoxFuture<'a, bool> {
        Box::pin(async { self.get_member(user_id).await.unwrap_or(None).is_some() })
    }

    fn member_identities(&self) -> BoxFuture<'_, Vec<UserIdentity>> {
        Box::pin(async {
            let members = self
                .members(RoomMemberships::JOIN | RoomMemberships::INVITE)
                .await
                .unwrap_or_else(|_| Default::default());

            let mut ret: Vec<UserIdentity> = Vec::new();
            for member in members {
                if let Some(i) = self.user_identity(member.user_id()).await {
                    ret.push(i);
                }
            }
            ret
        })
    }

    fn user_identity<'a>(&'a self, user_id: &'a UserId) -> BoxFuture<'a, Option<UserIdentity>> {
        Box::pin(async {
            self.client
                .encryption()
                .get_user_identity(user_id)
                .await
                .unwrap_or(None)
                .map(|u| u.underlying_identity())
        })
    }
}

/// A wrapper for a weak client and a room id that allows to lazily retrieve a
/// room, only when needed.
#[derive(Clone, Debug)]
pub(crate) struct WeakRoom {
    client: WeakClient,
    room_id: OwnedRoomId,
}

impl WeakRoom {
    /// Create a new `WeakRoom` given its weak components.
    pub fn new(client: WeakClient, room_id: OwnedRoomId) -> Self {
        Self { client, room_id }
    }

    /// Attempts to reconstruct the room.
    pub fn get(&self) -> Option<Room> {
        self.client.get().and_then(|client| client.get_room(&self.room_id))
    }

    /// The room id for that room.
    pub fn room_id(&self) -> &RoomId {
        &self.room_id
    }
}

/// Details of the (latest) invite.
#[derive(Debug, Clone)]
pub struct Invite {
    /// Who has been invited.
    pub invitee: RoomMember,

    /// The user ID of who sent the invite.
    ///
    /// This is useful if `Self::inviter` is `None`.
    pub inviter_id: OwnedUserId,

    /// Who sent the invite.
    ///
    /// If `None`, check `Self::inviter_id`, it might be useful as a fallback.
    pub inviter: Option<RoomMember>,
}

#[derive(Error, Debug)]
enum InvitationError {
    #[error("No membership event found")]
    EventMissing,
    /// Changed for Dirac: the own member event is not an invite.
    #[error("The membership event is not an invite")]
    NotAnInvite,
}

/// Receipts to send all at once.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Receipts {
    /// Fully-read marker (room account data).
    pub fully_read: Option<OwnedEventId>,
    /// Read receipt (public ephemeral room event).
    pub public_read_receipt: Option<OwnedEventId>,
    /// Read receipt (private ephemeral room event).
    pub private_read_receipt: Option<OwnedEventId>,
}

impl Receipts {
    /// Create an empty `Receipts`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the last event the user has read.
    ///
    /// It means that the user has read all the events before this event.
    ///
    /// This is a private marker only visible by the user.
    ///
    /// Note that this is technically not a receipt as it is persisted in the
    /// room account data.
    pub fn fully_read_marker(mut self, event_id: impl Into<Option<OwnedEventId>>) -> Self {
        self.fully_read = event_id.into();
        self
    }

    /// Set the last event presented to the user and forward it to the other
    /// users in the room.
    ///
    /// This is used to reset the unread messages/notification count and
    /// advertise to other users the last event that the user has likely seen.
    pub fn public_read_receipt(mut self, event_id: impl Into<Option<OwnedEventId>>) -> Self {
        self.public_read_receipt = event_id.into();
        self
    }

    /// Set the last event presented to the user and don't forward it.
    ///
    /// This is used to reset the unread messages/notification count.
    pub fn private_read_receipt(mut self, event_id: impl Into<Option<OwnedEventId>>) -> Self {
        self.private_read_receipt = event_id.into();
        self
    }

    /// Whether this `Receipts` is empty.
    pub fn is_empty(&self) -> bool {
        self.fully_read.is_none()
            && self.public_read_receipt.is_none()
            && self.private_read_receipt.is_none()
    }
}

/// [Parent space](https://spec.matrix.org/v1.8/client-server-api/#mspaceparent-relationships)
/// listed by a room, possibly validated by checking the space's state.
#[derive(Debug)]
pub enum ParentSpace {
    /// The room recognizes the given room as its parent, and the parent
    /// recognizes it as its child.
    Reciprocal(Room),
    /// The room recognizes the given room as its parent, but the parent does
    /// not recognizes it as its child. However, the author of the
    /// `m.space.parent` event in the room has a sufficient power level in the
    /// parent to create the child event.
    WithPowerlevel(Room),
    /// The room recognizes the given room as its parent, but the parent does
    /// not recognizes it as its child.
    Illegitimate(Room),
    /// The room recognizes the given id as its parent room, but we cannot check
    /// whether the parent recognizes it as its child.
    Unverifiable(OwnedRoomId),
}

pub(crate) trait EventSource {
    fn get_event(
        &self,
        event_id: &EventId,
    ) -> impl Future<Output = Result<TimelineEvent, Error>> + SendOutsideWasm;
}

impl EventSource for &Room {
    async fn get_event(&self, event_id: &EventId) -> Result<TimelineEvent, Error> {
        self.load_or_fetch_event(event_id, None).await
    }
}

/// Contains the current user's room member info and the optional room member
/// info of the sender of the `m.room.member` event that this info represents.
#[derive(Debug)]
pub struct RoomMemberWithSenderInfo {
    /// The actual room member.
    pub room_member: RoomMember,
    /// The info of the sender of the event `room_member` is based on, if
    /// available.
    pub sender_info: Option<RoomMember>,
}

/// Whether a room update reports state events of the given type, in the state
/// section of the sync response (state events found in the timeline are not
/// considered).
fn has_state_events_of_type(update: &RoomUpdate, event_type: &StateEventType) -> bool {
    // We only care about the state of rooms we are in.
    let RoomUpdate::Joined { updates, .. } = update else {
        return false;
    };

    let (State::Before(state_events) | State::After(state_events)) = &updates.state;

    state_events.iter().any(|raw| {
        raw.get_field::<StateEventType>("type")
            .ok()
            .flatten()
            .is_some_and(|received_type| received_type == *event_type)
    })
}

/// The content of an attachment's event with its extra content, as a JSON
/// object; `None` without extra content. Fields of the media event itself
/// take precedence over extra fields with the same name.
fn merge_attachment_extra_content(
    content: &RoomMessageEventContent,
    extra_content: Option<serde_json::Map<String, serde_json::Value>>,
) -> Result<Option<serde_json::Map<String, serde_json::Value>>> {
    let Some(extra_content) = extra_content.filter(|extra| !extra.is_empty()) else {
        return Ok(None);
    };
    let serde_json::Value::Object(mut object) =
        serde_json::to_value(content).map_err(|error| Error::UnknownError(Box::new(error)))?
    else {
        unreachable!("a room message event content always serializes to a JSON object");
    };
    for (key, value) in extra_content {
        match object.entry(key) {
            serde_json::map::Entry::Occupied(entry) => {
                warn!(key = entry.key(), "extra content field shadowed by the event's own field");
            }
            serde_json::map::Entry::Vacant(entry) => {
                entry.insert(value);
            }
        }
    }
    Ok(Some(object))
}

/// Changed for Dirac: how long a negative answer about the encryption of a
/// room this account created a moment ago is not taken (see
/// [`Room::encryption_state_for_sending`]).
pub const ENCRYPTION_SETTLE_TIME: Duration = Duration::from_secs(15);

/// Changed for Dirac: what the homeserver says of a room's encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EncryptionAnswer {
    /// It has an encryption event.
    Encrypted,
    /// It has none.
    Plain,
    /// It has none, and all of the state it was created with is there.
    PlainAsCreated,
}

/// Changed for Dirac: how something about to be sent to a room goes. There
/// is no "unknown": a room whose state does not settle it is not sent to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendingEncryption {
    /// Encrypted: the room is known to be encrypted.
    Encrypted,
    /// Encrypted, also its state events.
    #[cfg(feature = "experimental-encrypted-state-events")]
    StateEncrypted,
    /// In plaintext, this one thing: the homeserver said just now that the
    /// room's encryption event is not found, and nothing requires it.
    ConfirmedPlain,
}

impl SendingEncryption {
    /// Whether it goes encrypted.
    pub fn is_encrypted(self) -> bool {
        !matches!(self, Self::ConfirmedPlain)
    }
}

/// Changed for Dirac: what became of a write of a room's encryption that
/// [`Room::finish_encryption_write`] finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionWriteFinished {
    /// The room is encrypted, or the write was taken; or there was none.
    Done,
    /// The homeserver refused it: it is not written again. The room stays
    /// required to be encrypted.
    Refused,
    /// To be tried again, after this long if the homeserver said so.
    Again(Option<Duration>),
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use std::{collections::BTreeMap, time::Duration};

    use matrix_sdk_base::{ComposerDraft, DraftAttachment, store::ComposerDraftType};
    use matrix_sdk_test::{
        JoinedRoomBuilder, SyncResponseBuilder, TestRoom, User, async_test,
        event_factory::EventFactory,
    };
    use ruma::{
        RoomVersionId,
        api::client::retention::{
            RoomIdOrAllRooms,
            get_retention_configuration::msc1763::{LifetimeLimits, RetentionLimits},
        },
        device_id, event_id,
        events::{
            relation::RelationType,
            room::{member::MembershipState, retention::RoomRetentionEventContent},
        },
        owned_event_id, room_id, user_id,
    };
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path_regex},
    };

    use matrix_sdk_common::timeout::timeout;
    use ruma::{events::AnySyncStateEvent, serde::Raw, time::Instant};

    use crate::{
        Client, Error, Room,
        attachment::{AttachmentConfig, Thumbnail},
        config::RequestConfig,
        room::{
            EncryptionWriteFinished, SendingEncryption,
            messages::{IncludeRelations, ListThreadsOptions, RelationsOptions},
        },
        test_utils::{
            client::MockClientBuilder,
            mocks::{
                MatrixMockServer, RoomMessagesResponseTemplate, RoomRelationsResponseTemplate,
            },
        },
    };

    #[cfg(all(feature = "sqlite", feature = "e2e-encryption"))]
    #[async_test]
    async fn test_cache_invalidation_while_encrypt() {
        use matrix_sdk_test::message_like_event_content;

        let tmp_dir = tempfile::tempdir().unwrap();
        let sqlite_path = tmp_dir.path().join("cache_invalidation_while_encrypt.db");

        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| builder.sqlite_store(&sqlite_path, None))
            .build()
            .await;

        client.encryption().enable_cross_process_store_lock("client1".to_owned()).await.unwrap();

        // Mock receiving an event to create an internal room.
        let room = {
            server.mock_room_state_encryption().encrypted().mount().await;
            let f = EventFactory::new().sender(User::Default);
            server
                .sync_room(
                    &client,
                    JoinedRoomBuilder::default()
                        .add_state_event(f.member(User::Default).display_name("example"))
                        .add_state_event(f.power_levels())
                        .add_state_event(f.room_encryption()),
                )
                .await
        };
        // Changed for Dirac: no key is shared by a member list that is not
        // whole; this one is.
        room.mark_members_synced();

        // Step 1, preshare the room keys.
        room.preshare_room_key(0, Instant::now()).await.unwrap();

        // Step 2, force lock invalidation by pretending another client obtained
        // the lock.
        {
            let client = server
                .client_builder()
                .on_builder(|builder| builder.sqlite_store(&sqlite_path, None))
                .build()
                .await;
            client
                .encryption()
                .enable_cross_process_store_lock("client2".to_owned())
                .await
                .unwrap();

            let guard = client.encryption().spin_lock_store(None).await.unwrap();
            assert!(guard.is_some());
        }

        // Step 3, take the crypto-store lock.
        let guard = client.encryption().spin_lock_store(None).await.unwrap();
        assert!(guard.is_some());

        // Step 4, try to encrypt a message.
        let olm = client.olm_machine().await;
        let olm = olm.as_ref().expect("Olm machine wasn't started");

        // Now pretend we're encrypting an event; the olm machine shouldn't rely
        // on caching the outgoing session before.
        let _encrypted_content = olm
            .encrypt_room_event_raw(room.room_id(), "test-event", &message_like_event_content!({}))
            .await
            .unwrap();
    }

    #[async_test]
    async fn test_composer_draft() {
        let client = MockClientBuilder::new(None).build().await;

        let response = SyncResponseBuilder::default()
            .add_joined_room(JoinedRoomBuilder::default())
            .build_sync_response();
        client.base_client().receive_sync_response(response).await.unwrap();
        let room = client.get_room(TestRoom::Default.into()).expect("Room should exist");

        assert_eq!(room.load_composer_draft(None).await.unwrap(), None);

        // Save 2 drafts, one for the room and one for a thread.

        let draft = ComposerDraft {
            plain_text: "Hello, world!".to_owned(),
            html_text: Some("<strong>Hello</strong>, world!".to_owned()),
            draft_type: ComposerDraftType::NewMessage,
            attachments: vec![DraftAttachment {
                filename: "cat.txt".to_owned(),
                content: matrix_sdk_base::DraftAttachmentContent::File {
                    data: b"meow".to_vec(),
                    mimetype: Some("text/plain".to_owned()),
                    size: Some(5),
                },
            }],
        };

        room.save_composer_draft(draft.clone(), None).await.unwrap();

        let thread_root = owned_event_id!("$thread_root:b.c");
        let thread_draft = ComposerDraft {
            plain_text: "Hello, thread!".to_owned(),
            html_text: Some("<strong>Hello</strong>, thread!".to_owned()),
            draft_type: ComposerDraftType::NewMessage,
            attachments: vec![DraftAttachment {
                filename: "dog.txt".to_owned(),
                content: matrix_sdk_base::DraftAttachmentContent::File {
                    data: b"wuv".to_vec(),
                    mimetype: Some("text/plain".to_owned()),
                    size: Some(4),
                },
            }],
        };

        room.save_composer_draft(thread_draft.clone(), Some(&thread_root)).await.unwrap();

        // Check that the room draft was saved correctly
        assert_eq!(room.load_composer_draft(None).await.unwrap(), Some(draft));

        // Check that the thread draft was saved correctly
        assert_eq!(
            room.load_composer_draft(Some(&thread_root)).await.unwrap(),
            Some(thread_draft.clone())
        );

        // Clear the room draft
        room.clear_composer_draft(None).await.unwrap();
        assert_eq!(room.load_composer_draft(None).await.unwrap(), None);

        // Check that the thread one is still there
        assert_eq!(room.load_composer_draft(Some(&thread_root)).await.unwrap(), Some(thread_draft));

        // Clear the thread draft as well
        room.clear_composer_draft(Some(&thread_root)).await.unwrap();
        assert_eq!(room.load_composer_draft(Some(&thread_root)).await.unwrap(), None);
    }

    #[async_test]
    async fn test_mark_join_requests_as_seen() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let event_id = event_id!("$a:b.c");
        let user_id = User::Alice;

        let f = EventFactory::new();
        let joined_room_builder = JoinedRoomBuilder::default().add_state_event(
            f.member(user_id).membership(MembershipState::Knock).event_id(event_id),
        );
        let room = server.sync_room(&client, joined_room_builder).await;

        // When loading the initial seen ids, there are none
        let seen_ids =
            room.get_seen_knock_request_ids().await.expect("Couldn't load seen join request ids");
        assert!(seen_ids.is_empty());

        // We mark a random event id as seen
        room.mark_knock_requests_as_seen(&[user_id.into()])
            .await
            .expect("Couldn't mark join request as seen");

        // Then we can check it was successfully marked as seen
        let seen_ids =
            room.get_seen_knock_request_ids().await.expect("Couldn't load seen join request ids");
        assert_eq!(seen_ids.len(), 1);
        assert_eq!(
            seen_ids.into_iter().next().expect("No next value"),
            (event_id.to_owned(), user_id.into())
        )
    }

    #[async_test]
    async fn test_own_room_membership_with_no_own_member_event() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let room = server.sync_default_joined_room(&client).await;

        // Since there is no member event for the own user, the method fails.
        // This should never happen in an actual room.
        let error = room.member_with_sender_info(client.user_id().unwrap()).await.err();
        assert!(error.is_some());
    }

    #[async_test]
    async fn test_own_room_membership_with_own_member_event_but_unknown_sender() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();

        let f = EventFactory::new().sender(User::Alice);
        let joined_room_builder = JoinedRoomBuilder::default().add_state_event(f.member(user_id));
        let room = server.sync_room(&client, joined_room_builder).await;

        // When we load the membership details
        let ret = room
            .member_with_sender_info(user_id)
            .await
            .expect("Room member info should be available");

        // We get the member info for the current user
        assert_eq!(ret.room_member.event().user_id(), user_id);

        // But there is no info for the sender
        assert!(ret.sender_info.is_none());
    }

    #[async_test]
    async fn test_own_room_membership_with_own_member_event_and_own_sender() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();

        let f = EventFactory::new().sender(user_id);
        let joined_room_builder = JoinedRoomBuilder::default().add_state_event(f.member(user_id));
        let room = server.sync_room(&client, joined_room_builder).await;

        // When we load the membership details
        let ret = room
            .member_with_sender_info(user_id)
            .await
            .expect("Room member info should be available");

        // We get the current user's member info
        assert_eq!(ret.room_member.event().user_id(), user_id);

        // And the sender has the same info, since it's also the current user
        assert!(ret.sender_info.is_some());
        assert_eq!(ret.sender_info.unwrap().event().user_id(), user_id);
    }

    #[async_test]
    async fn test_own_room_membership_with_own_member_event_and_known_sender() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();
        let sender_id = User::Alice;

        let f = EventFactory::new().sender(sender_id);
        let joined_room_builder = JoinedRoomBuilder::default().add_state_bulk(vec![
            f.member(user_id).into(),
            // The sender info comes from the sync
            f.member(sender_id).into(),
        ]);
        let room = server.sync_room(&client, joined_room_builder).await;

        // When we load the membership details
        let ret = room
            .member_with_sender_info(user_id)
            .await
            .expect("Room member info should be available");

        // We get the current user's member info
        assert_eq!(ret.room_member.event().user_id(), user_id);

        // And also the sender info from the events received in the sync
        assert!(ret.sender_info.is_some());
        assert_eq!(ret.sender_info.unwrap().event().user_id(), sender_id);
    }

    #[async_test]
    async fn test_own_room_membership_with_own_member_event_and_unknown_but_available_sender() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let user_id = client.user_id().unwrap();
        let sender_id = User::Alice;

        let f = EventFactory::new().default_room().sender(sender_id);
        let joined_room_builder = JoinedRoomBuilder::default().add_state_event(f.member(user_id));
        let room = server.sync_room(&client, joined_room_builder).await;

        // We'll receive the member info through the /members endpoint
        server.mock_get_members().ok(vec![f.member(sender_id).into()]).mock_once().mount().await;

        // We get the current user's member info
        let ret = room
            .member_with_sender_info(user_id)
            .await
            .expect("Room member info should be available");

        // We get the current user's member info
        assert_eq!(ret.room_member.event().user_id(), user_id);

        // And also the sender info from the /members endpoint
        assert!(ret.sender_info.is_some());
        assert_eq!(ret.sender_info.unwrap().event().user_id(), sender_id);
    }

    #[async_test]
    async fn test_list_threads() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let sender_id = User::Alice;
        let f = EventFactory::new().default_room().sender(sender_id);

        let eid1 = event_id!("$1");
        let eid2 = event_id!("$2");
        let batch1 = vec![f.text_msg("Thread root 1").event_id(eid1).into_raw()];
        let batch2 = vec![f.text_msg("Thread root 2").event_id(eid2).into_raw()];

        server
            .mock_room_threads()
            .ok(batch1.clone(), Some("prev_batch".to_owned()))
            .mock_once()
            .mount()
            .await;
        server
            .mock_room_threads()
            .match_from("prev_batch")
            .ok(batch2, None)
            .mock_once()
            .mount()
            .await;

        let room = server.sync_default_joined_room(&client).await;
        let result =
            room.list_threads(ListThreadsOptions::default()).await.expect("Failed to list threads");
        assert_eq!(result.chunk.len(), 1);
        assert_eq!(result.chunk[0].event_id().unwrap(), eid1);
        assert!(result.prev_batch_token.is_some());

        let opts = ListThreadsOptions { from: result.prev_batch_token, ..Default::default() };
        let result = room.list_threads(opts).await.expect("Failed to list threads");
        assert_eq!(result.chunk.len(), 1);
        assert_eq!(result.chunk[0].event_id().unwrap(), eid2);
        assert!(result.prev_batch_token.is_none());
    }

    #[async_test]
    async fn test_relations() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let sender_id = User::Alice;
        let f = EventFactory::new().default_room().sender(sender_id);

        let target_event_id = owned_event_id!("$target");
        let eid1 = event_id!("$1");
        let eid2 = event_id!("$2");
        let batch1 = vec![f.text_msg("Related event 1").event_id(eid1).into_raw()];
        let batch2 = vec![f.text_msg("Related event 2").event_id(eid2).into_raw()];

        server
            .mock_room_relations()
            .match_target_event(target_event_id.clone())
            .ok(RoomRelationsResponseTemplate::default().events(batch1).next_batch("next_batch"))
            .mock_once()
            .mount()
            .await;

        server
            .mock_room_relations()
            .match_target_event(target_event_id.clone())
            .match_from("next_batch")
            .ok(RoomRelationsResponseTemplate::default().events(batch2))
            .mock_once()
            .mount()
            .await;

        let room = server.sync_default_joined_room(&client).await;

        // Main endpoint: no relation type filtered out.
        let mut opts = RelationsOptions {
            include_relations: IncludeRelations::AllRelations,
            ..Default::default()
        };
        let result = room
            .relations(target_event_id.clone(), opts.clone())
            .await
            .expect("Failed to list relations the first time");
        assert_eq!(result.chunk.len(), 1);
        assert_eq!(result.chunk[0].event_id().unwrap(), eid1);
        assert!(result.prev_batch_token.is_none());
        assert!(result.next_batch_token.is_some());
        assert!(result.recursion_depth.is_none());

        opts.from = result.next_batch_token;
        let result = room
            .relations(target_event_id, opts)
            .await
            .expect("Failed to list relations the second time");
        assert_eq!(result.chunk.len(), 1);
        assert_eq!(result.chunk[0].event_id().unwrap(), eid2);
        assert!(result.prev_batch_token.is_none());
        assert!(result.next_batch_token.is_none());
        assert!(result.recursion_depth.is_none());
    }

    #[async_test]
    async fn test_relations_with_reltype() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let sender_id = User::Alice;
        let f = EventFactory::new().default_room().sender(sender_id);

        let target_event_id = owned_event_id!("$target");
        let eid1 = event_id!("$1");
        let eid2 = event_id!("$2");
        let batch1 = vec![f.text_msg("In-thread event 1").event_id(eid1).into_raw()];
        let batch2 = vec![f.text_msg("In-thread event 2").event_id(eid2).into_raw()];

        server
            .mock_room_relations()
            .match_target_event(target_event_id.clone())
            .match_subrequest(IncludeRelations::RelationsOfType(RelationType::Thread))
            .ok(RoomRelationsResponseTemplate::default().events(batch1).next_batch("next_batch"))
            .mock_once()
            .mount()
            .await;

        server
            .mock_room_relations()
            .match_target_event(target_event_id.clone())
            .match_from("next_batch")
            .match_subrequest(IncludeRelations::RelationsOfType(RelationType::Thread))
            .ok(RoomRelationsResponseTemplate::default().events(batch2))
            .mock_once()
            .mount()
            .await;

        let room = server.sync_default_joined_room(&client).await;

        // Reltype-filtered endpoint, for threads \o/
        let mut opts = RelationsOptions {
            include_relations: IncludeRelations::RelationsOfType(RelationType::Thread),
            ..Default::default()
        };
        let result = room
            .relations(target_event_id.clone(), opts.clone())
            .await
            .expect("Failed to list relations the first time");
        assert_eq!(result.chunk.len(), 1);
        assert_eq!(result.chunk[0].event_id().unwrap(), eid1);
        assert!(result.prev_batch_token.is_none());
        assert!(result.next_batch_token.is_some());
        assert!(result.recursion_depth.is_none());

        opts.from = result.next_batch_token;
        let result = room
            .relations(target_event_id, opts)
            .await
            .expect("Failed to list relations the second time");
        assert_eq!(result.chunk.len(), 1);
        assert_eq!(result.chunk[0].event_id().unwrap(), eid2);
        assert!(result.prev_batch_token.is_none());
        assert!(result.next_batch_token.is_none());
        assert!(result.recursion_depth.is_none());
    }

    #[async_test]
    async fn test_power_levels_computation() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let sender_id = client.user_id().expect("No session id");
        let f = EventFactory::new().sender(sender_id);

        // Computing the power levels will need these 3 state events:
        let room_create_event = f.create(sender_id, RoomVersionId::V1).into();
        let power_levels_event = f.power_levels().set_users([(sender_id, 50)]).into();
        let room_member_event = f.member(sender_id).into();

        // With only the room member event
        let room = server
            .sync_room(&client, JoinedRoomBuilder::default().add_state_bulk([room_member_event]))
            .await;
        let ctx = room
            .push_condition_room_ctx()
            .await
            .expect("Failed to get push condition context")
            .expect("Could not get push condition context");

        // The internal power levels couldn't be computed
        assert!(ctx.power_levels.is_none());

        // Adding the room creation event
        let room = server
            .sync_room(&client, JoinedRoomBuilder::default().add_state_bulk([room_create_event]))
            .await;
        let ctx = room
            .push_condition_room_ctx()
            .await
            .expect("Failed to get push condition context")
            .expect("Could not get push condition context");

        // The internal power levels still couldn't be computed
        assert!(ctx.power_levels.is_none());

        // With the room member, room creation and the power levels events
        let room = server
            .sync_room(&client, JoinedRoomBuilder::default().add_state_bulk([power_levels_event]))
            .await;
        let ctx = room
            .push_condition_room_ctx()
            .await
            .expect("Failed to get push condition context")
            .expect("Could not get push condition context");

        // The internal power levels can finally be computed
        assert!(ctx.power_levels.is_some());
    }

    // effective retention tests

    const ONE_DAY: Duration = Duration::from_secs(86_400);
    const ONE_WEEK: Duration = Duration::from_secs(86_400 * 7);
    const ONE_HOUR: Duration = Duration::from_secs(3_600);

    async fn room_with_retention(
        server: &MatrixMockServer,
        client: &Client,
        content: RoomRetentionEventContent,
    ) -> Room {
        server
            .sync_room(
                client,
                JoinedRoomBuilder::default().add_state_event(
                    EventFactory::new().sender(User::Alice).event(content).state_key(""),
                ),
            )
            .await
    }

    #[async_test]
    async fn test_effective_retention_no_policy_anywhere() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;

        let _mock = server.mock_get_retention_configuration().ok_empty().mount_as_scoped().await;

        let result = room.effective_retention(true).await.unwrap();
        assert!(result.is_none());
    }

    #[async_test]
    async fn test_effective_retention_endpoint_not_implemented() {
        // A homeserver that hasn't implemented MSC1763 responds to the
        // retention configuration endpoint with `M_UNRECOGNIZED`. This
        // shouldn't surface as an error, since a server that doesn't support
        // the endpoint also won't enforce any server-side purging.
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = room_with_retention(
            &server,
            &client,
            RoomRetentionEventContent::new().at_most(ONE_DAY).unwrap(),
        )
        .await;

        server.mock_get_retention_configuration().error_unrecognized().mount().await;

        let result = room.effective_retention(true).await.unwrap();
        assert!(result.is_none());
    }

    #[async_test]
    async fn test_effective_retention_without_refresh() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;

        // Nothing is cached and we can't refresh: no request is made, and there
        // is no effective retention policy.
        {
            let _mock = server
                .mock_get_retention_configuration()
                .ok_empty()
                .never()
                .mount_as_scoped()
                .await;

            assert!(room.effective_retention(false).await.unwrap().is_none());
        }

        // Cache a value.
        {
            let _mock = server
                .mock_get_retention_configuration()
                .ok(
                    BTreeMap::from([(
                        RoomIdOrAllRooms::AllRooms,
                        RoomRetentionEventContent::new().at_most(ONE_WEEK).unwrap(),
                    )]),
                    RetentionLimits::default(),
                )
                .mount_as_scoped()
                .await;

            client.fetch_retention_configuration().await.unwrap();
        }

        // Expire the cached value.
        let mut cached = client.inner.caches.retention_configuration.get().unwrap();
        cached.expire();
        client.inner.caches.retention_configuration.set(Some(cached));

        // The stale cached value is used without making a request.
        let _mock =
            server.mock_get_retention_configuration().ok_empty().never().mount_as_scoped().await;

        let result = room.effective_retention(false).await.unwrap().unwrap();
        assert_eq!(result.max_lifetime(), Some(ONE_WEEK));
    }

    #[async_test]
    async fn test_effective_retention_server_default_only() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;

        let _mock = server
            .mock_get_retention_configuration()
            .ok(
                BTreeMap::from([(
                    RoomIdOrAllRooms::AllRooms,
                    RoomRetentionEventContent::new().at_most(ONE_WEEK).unwrap(),
                )]),
                RetentionLimits::default(),
            )
            .mount_as_scoped()
            .await;

        let result = room.effective_retention(true).await.unwrap().unwrap();
        assert_eq!(result.max_lifetime(), Some(ONE_WEEK));
        assert!(result.min_lifetime().is_none());
    }

    #[async_test]
    async fn test_subscribe_to_effective_retention() {
        use std::pin::pin;

        use stream_assert::assert_pending;

        use crate::assert_next_matches_with_timeout;

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        let f = EventFactory::new().sender(User::Alice);

        let stream = room.subscribe_to_effective_retention();
        let mut stream = pin!(stream);

        // The server configuration was never fetched.
        assert_next_matches_with_timeout!(stream, None);
        assert_pending!(stream);

        // The server configuration is fetched: the server default applies.
        {
            let _mock = server
                .mock_get_retention_configuration()
                .ok(
                    BTreeMap::from([(
                        RoomIdOrAllRooms::AllRooms,
                        RoomRetentionEventContent::new().at_most(ONE_WEEK).unwrap(),
                    )]),
                    RetentionLimits::default(),
                )
                .mount_as_scoped()
                .await;

            client.fetch_retention_configuration().await.unwrap();
        }

        assert_next_matches_with_timeout!(stream, Some(retention) => {
            assert_eq!(retention.max_lifetime(), Some(ONE_WEEK));
        });
        assert_pending!(stream);

        // The room sets its own retention policy.
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::default().add_state_event(
                    f.event(RoomRetentionEventContent::new().at_most(ONE_DAY).unwrap())
                        .state_key(""),
                ),
            )
            .await;

        assert_next_matches_with_timeout!(stream, Some(retention) => {
            assert_eq!(retention.max_lifetime(), Some(ONE_DAY));
        });
        assert_pending!(stream);

        // A room info change unrelated to the retention doesn't yield anything.
        server
            .sync_room(&client, JoinedRoomBuilder::default().add_state_event(f.room_name("Name")))
            .await;

        assert_pending!(stream);

        // The server configuration is refreshed with a per-room override, which
        // takes precedence over the room's policy.
        {
            let _mock = server
                .mock_get_retention_configuration()
                .ok(
                    BTreeMap::from([(
                        RoomIdOrAllRooms::RoomId(TestRoom::Default.into()),
                        RoomRetentionEventContent::new().at_most(ONE_HOUR).unwrap(),
                    )]),
                    RetentionLimits::default(),
                )
                .mount_as_scoped()
                .await;

            client.fetch_retention_configuration().await.unwrap();
        }

        assert_next_matches_with_timeout!(stream, Some(retention) => {
            assert_eq!(retention.max_lifetime(), Some(ONE_HOUR));
        });
        assert_pending!(stream);
    }

    #[async_test]
    async fn test_effective_retention_server_room_override() {
        // Server per-room override should win even if room has its own state
        // event.
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = room_with_retention(
            &server,
            &client,
            RoomRetentionEventContent::new().at_most(ONE_DAY).unwrap(),
        )
        .await;

        let _mock = server
            .mock_get_retention_configuration()
            .ok(
                BTreeMap::from([
                    (
                        RoomIdOrAllRooms::AllRooms,
                        RoomRetentionEventContent::new().at_most(ONE_WEEK).unwrap(),
                    ),
                    (
                        RoomIdOrAllRooms::RoomId(TestRoom::Default.into()),
                        RoomRetentionEventContent::new().at_most(ONE_HOUR).unwrap(),
                    ),
                ]),
                RetentionLimits::default(),
            )
            .mount_as_scoped()
            .await;

        let result = room.effective_retention(true).await.unwrap().unwrap();
        assert_eq!(result.max_lifetime(), Some(ONE_HOUR));
    }

    #[async_test]
    async fn test_effective_retention_room_policy_with_limits() {
        struct TestCase {
            description: &'static str,
            room_max: Option<Duration>,
            room_min: Option<Duration>,
            limits: RetentionLimits,
            expected_max: Option<Duration>,
            expected_min: Option<Duration>,
        }

        let test_cases = vec![
            TestCase {
                description: "room sets `max_lifetime` only, no server limits configured",
                room_max: Some(ONE_DAY),
                room_min: None,
                limits: RetentionLimits::default(),
                expected_max: Some(ONE_DAY),
                expected_min: None,
            },
            TestCase {
                description: "room sets `min_lifetime` only, no server limits configured",
                room_max: None,
                room_min: Some(ONE_HOUR),
                limits: RetentionLimits::default(),
                expected_max: None,
                expected_min: Some(ONE_HOUR),
            },
            TestCase {
                description: "room sets `max_lifetime` and `min_lifetime`, no server limits configured",
                room_max: Some(ONE_DAY),
                room_min: Some(ONE_HOUR),
                limits: RetentionLimits::default(),
                expected_max: Some(ONE_DAY),
                expected_min: Some(ONE_HOUR),
            },
            TestCase {
                description: "room `max_lifetime` above server `max_lifetime.max` → outcome uses server `max_lifetime.max`",
                room_max: Some(ONE_WEEK),
                room_min: None,
                limits: RetentionLimits::new(None, LifetimeLimits::from_range(..=ONE_DAY)),
                expected_max: Some(ONE_DAY),
                expected_min: None,
            },
            TestCase {
                description: "room `max_lifetime` below server `max_lifetime.min` → outcome uses server `max_lifetime.min`",
                room_max: Some(ONE_HOUR),
                room_min: None,
                limits: RetentionLimits::new(None, LifetimeLimits::from_range(ONE_DAY..)),
                expected_max: Some(ONE_DAY),
                expected_min: None,
            },
            TestCase {
                description: "room `min_lifetime` above server `min_lifetime.max` → outcome uses server `min_lifetime.max`",
                room_max: None,
                room_min: Some(ONE_WEEK),
                limits: RetentionLimits::new(LifetimeLimits::from_range(..=ONE_DAY), None),
                expected_max: None,
                expected_min: Some(ONE_DAY),
            },
            TestCase {
                description: "room `min_lifetime` below server `min_lifetime.min` → outcome uses server `min_lifetime.min`",
                room_max: None,
                room_min: Some(ONE_HOUR),
                limits: RetentionLimits::new(LifetimeLimits::from_range(ONE_DAY..), None),
                expected_max: None,
                expected_min: Some(ONE_DAY),
            },
            TestCase {
                description: "room `max_lifetime` and `min_lifetime` both within their respective server limits → unchanged",
                room_max: Some(ONE_DAY),
                room_min: Some(ONE_HOUR),
                limits: RetentionLimits::new(
                    LifetimeLimits::from_range(Duration::from_secs(60)..=ONE_DAY),
                    LifetimeLimits::from_range(ONE_HOUR..=ONE_WEEK),
                ),
                expected_max: Some(ONE_DAY),
                expected_min: Some(ONE_HOUR),
            },
            TestCase {
                description: "room `max_lifetime` omitted, server `max_lifetime.min` is used",
                room_max: None,
                room_min: None,
                limits: RetentionLimits::new(None, LifetimeLimits::from_range(ONE_DAY..)),
                expected_max: Some(ONE_DAY),
                expected_min: None,
            },
            TestCase {
                description: "room `min_lifetime` omitted, server `min_lifetime.min` is used",
                room_max: None,
                room_min: None,
                limits: RetentionLimits::new(LifetimeLimits::from_range(ONE_HOUR..), None),
                expected_max: None,
                expected_min: Some(ONE_HOUR),
            },
            TestCase {
                description: "independently-clamped `max_lifetime`/`min_lifetime` cross → `min_lifetime` capped down to `max_lifetime`",
                room_max: Some(ONE_DAY),
                room_min: Some(ONE_HOUR),
                limits: RetentionLimits::new(
                    LifetimeLimits::from_range(ONE_WEEK..),
                    LifetimeLimits::from_range(..=ONE_HOUR),
                ),
                expected_max: Some(ONE_HOUR),
                expected_min: Some(ONE_HOUR),
            },
            TestCase {
                description: "room `max_lifetime` omitted, server sets `max_lifetime.max` but no `.min` → stays unbounded (documents MSC1763 gap)",
                room_max: None,
                room_min: None,
                limits: RetentionLimits::new(None, LifetimeLimits::from_range(..=ONE_WEEK)),
                expected_max: None,
                expected_min: None,
            },
        ];

        for case in test_cases {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;

            let mut content = RoomRetentionEventContent::new();
            if let Some(max) = case.room_max {
                content = content.at_most(max).unwrap();
            }
            if let Some(min) = case.room_min {
                content = content.at_least(min).unwrap();
            }

            let room = room_with_retention(&server, &client, content).await;

            let _mock = server
                .mock_get_retention_configuration()
                .ok(BTreeMap::new(), case.limits)
                .mount_as_scoped()
                .await;

            let result = room
                .effective_retention(true)
                .await
                .unwrap_or_else(|e| panic!("{}: effective_retention failed: {e}", case.description))
                .unwrap_or_else(|| panic!("{}: expected Some, got None", case.description));

            assert_eq!(result.max_lifetime(), case.expected_max, "{}", case.description);
            assert_eq!(result.min_lifetime(), case.expected_min, "{}", case.description);
        }
    }

    #[async_test]
    async fn test_send_state_event_raw_with_request_config() {
        let server = MatrixMockServer::new().await;
        // The client retries by default, the request below must override that.
        let client = server
            .client_builder()
            .on_builder(|builder| builder.request_config(RequestConfig::new().retry_limit(3)))
            .build()
            .await;
        let room = server.sync_default_joined_room(&client).await;

        server.mock_room_send_state().error500().expect(1).mount().await;

        room.send_state_event_raw("org.example.custom", "", serde_json::json!({}))
            .with_request_config(RequestConfig::new().disable_retry())
            .await
            .unwrap_err();
    }

    // Changed for Dirac: sync saves the event that turned encryption on, and
    // then a lookup that read "no encryption" before it saves its answer: the
    // room stays encrypted.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_late_lookup_never_turns_encryption_off() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = room_id!("!late:b.c");
        let room = server.sync_joined_room(&client, room_id).await;
        server
            .mock_room_state_encryption()
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(
                        serde_json::json!({ "errcode": "M_NOT_FOUND", "error": "not found" }),
                    )
                    .set_delay(Duration::from_millis(200)),
            )
            .mount()
            .await;

        // While the store is held, sync's save queues up first, then the
        // lookup's, which has its answer by then.
        let store = client.base_client().state_store_lock().lock().await;
        let sync = server.sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_event(
                EventFactory::new().sender(user_id!("@alice:b.c")).room_encryption(),
            ),
        );
        let lookup = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            room.request_encryption_state().await
        };
        let release = async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            drop(store);
        };
        let (_, lookup, ()) = tokio::join!(sync, lookup, release);

        lookup.unwrap();
        assert!(room.encryption_state().is_encrypted());
    }

    /// How many times the room's whole state was asked for.
    async fn state_reads(server: &MatrixMockServer) -> usize {
        let requests = server.server().received_requests().await.unwrap_or_default();
        requests.iter().filter(|request| request.url.path().ends_with("/state")).count()
    }

    /// A state event as the homeserver lists it in a room's whole state.
    fn listed(
        kind: &str,
        key: &str,
        sender: &str,
        content: serde_json::Value,
    ) -> serde_json::Value {
        serde_json::json!({
            "type": kind, "state_key": key, "sender": sender, "content": content,
            "event_id": format!("${kind}{key}"), "origin_server_ts": 1,
            "room_id": "!created:example.org",
        })
    }

    /// The state of a room this account (`@example:localhost`) just created,
    /// up to its join rule, and `more`.
    fn state_so_far(join_rule: &str, more: Vec<serde_json::Value>) -> ResponseTemplate {
        let own = "@example:localhost";
        let mut state = vec![
            listed("m.room.create", "", own, serde_json::json!({ "room_version": "11" })),
            listed("m.room.member", own, own, serde_json::json!({ "membership": "join" })),
            listed("m.room.join_rules", "", own, serde_json::json!({ "join_rule": join_rule })),
        ];
        state.extend(more);
        ResponseTemplate::new(200).set_body_json(state)
    }

    fn whole_state() -> wiremock::MockBuilder {
        Mock::given(method("GET")).and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/state$"))
    }

    /// How many times the room's encryption state was asked for.
    async fn encryption_reads(server: &MatrixMockServer) -> usize {
        server
            .server()
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| {
                request.method == wiremock::http::Method::GET
                    && request.url.path().contains("/state/m.room.encryption")
            })
            .count()
    }

    /// A joined room whose create event this account (`@example:localhost`)
    /// or someone else sent, and a homeserver that says its create event is
    /// `age` old.
    async fn created_room(
        server: &MatrixMockServer,
        client: &Client,
        creator: &ruma::UserId,
        age: Option<u64>,
    ) -> Room {
        let room_id = room_id!("!created:example.org");
        let room = server
            .sync_room(
                client,
                JoinedRoomBuilder::new(room_id).add_state_event(
                    EventFactory::new()
                        .create(creator.to_owned(), RoomVersionId::V11)
                        .event_id(event_id!("$create")),
                ),
            )
            .await;
        if let Some(age) = age {
            Mock::given(method("GET"))
                .and(path_regex(r"^/_matrix/client/v3/rooms/.*/event/.*create"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "type": "m.room.create",
                    "state_key": "",
                    "event_id": "$create",
                    "room_id": room_id,
                    "sender": creator,
                    "origin_server_ts": 1,
                    "content": { "room_version": "11" },
                    "unsigned": { "age": age },
                })))
                .mount(server.server())
                .await;
        }
        room
    }

    // Changed for Dirac: a "not found" for a room this account created
    // 15,000 ms ago or more is taken at once, after one question; one
    // created 14,000 ms ago is asked about again once its settle time is
    // over, and the earlier answer is not reused. A room someone else created
    // is never delayed, and its age is not even asked for. (The young room
    // was 14,999 ms old: its settle time ended a millisecond after the
    // answer came, before the question was asked under load.)
    #[async_test]
    async fn test_the_settle_time_holds_a_negative_only_for_a_young_room_of_the_account() {
        let own = user_id!("@example:localhost");
        for (creator, age, whole) in
            [(own, 15_000, 0), (own, 14_000, 1), (user_id!("@other:example.org"), 0, 0)]
        {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;
            let room = created_room(&server, &client, creator, Some(age)).await;
            server.mock_room_state_encryption().plain().mount().await;
            whole_state().respond_with(state_so_far("invite", vec![])).mount(server.server()).await;
            let decided = room.encryption_state_for_sending().await.unwrap();
            assert_eq!(decided, SendingEncryption::ConfirmedPlain, "{creator} {age}");
            assert_eq!(state_reads(&server).await, whole, "{creator} {age}");
            assert_eq!(encryption_reads(&server).await, 1, "{creator} {age}");
            room.check_plain_dispatch().unwrap();
        }
    }

    // Changed for Dirac: during the settle time of a room created here, an
    // encryption event that sync brings ends the wait at once: encrypted.
    // Without an age from the homeserver, the settle time counts from when
    // this client created the room.
    #[async_test]
    async fn test_encryption_during_the_settle_time_is_taken_at_once() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = created_room(&server, &client, user_id!("@example:localhost"), None).await;
        client.room_created_here(room.room_id()).await.unwrap();
        server.mock_room_state_encryption().plain().mount().await;
        whole_state().respond_with(state_so_far("invite", vec![])).mount(server.server()).await;
        let deciding = {
            let room = room.clone();
            tokio::spawn(async move { room.encryption_state_for_sending().await })
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!deciding.is_finished());
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room.room_id()).add_state_event(
                    EventFactory::new().sender(user_id!("@example:localhost")).room_encryption(),
                ),
            )
            .await;
        let decided = timeout(deciding, Duration::from_secs(2)).await.unwrap().unwrap().unwrap();
        assert!(decided.is_encrypted());
    }

    /// What is decided within a second for a room this client just created
    /// (with `name`), when the homeserver answers with `state`: nothing if it
    /// waits.
    async fn decided_by(
        state: ResponseTemplate,
        name: Option<&str>,
    ) -> Option<crate::Result<SendingEncryption>> {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = created_room(&server, &client, user_id!("@example:localhost"), Some(0)).await;
        client.room_created_here(room.room_id()).await.unwrap();
        client.room_created_with(room.room_id(), name.map(ToOwned::to_owned), None);
        // What a homeserver that lags behind says to the question by itself.
        server.mock_room_state_encryption().plain().mount().await;
        whole_state().respond_with(state).mount(server.server()).await;
        let decided = timeout(room.encryption_state_for_sending(), Duration::from_secs(1)).await;
        assert_eq!(state_reads(&server).await, 1);
        assert_eq!(encryption_reads(&server).await, 0, "no other question than the one");
        if let Ok(Ok(SendingEncryption::ConfirmedPlain)) = decided {
            room.check_plain_dispatch().unwrap();
            assert!(client.room_protection(room.room_id()).await.unwrap().settled);
            // The next thing is asked about by the one event, as in any room.
            room.encryption_state_for_sending().await.unwrap();
            assert_eq!(state_reads(&server).await, 1);
            assert_eq!(encryption_reads(&server).await, 1);
        }
        decided.ok()
    }

    // Changed for Dirac: a state that has what a creation writes last has all
    // of the initial state: without encryption in it, plaintext goes at once.
    #[async_test]
    async fn test_a_new_room_whose_creation_is_over_is_sent_to_at_once() {
        let (own, other) = ("@example:localhost", "@other:example.org");
        let member = |sender: &str, membership: &str| {
            let content = serde_json::json!({ "membership": membership });
            listed("m.room.member", other, sender, content)
        };
        let named =
            |name: &str| listed("m.room.name", "", own, serde_json::json!({ "name": name }));
        for (what, rule, more, name) in [
            ("an invitation", "invite", member(own, "invite"), None),
            ("an invitation, open to all", "public", member(own, "invite"), None),
            ("who was invited has joined", "invite", member(other, "join"), None),
            ("the name it was created with", "public", named("Tea"), Some("Tea")),
        ] {
            let decided = decided_by(state_so_far(rule, vec![more]), name).await;
            let decided = decided.expect(what).unwrap();
            assert_eq!(decided, SendingEncryption::ConfirmedPlain, "{what}");
        }
    }

    // Changed for Dirac: anything else in the state may be there before the
    // encryption is: held as long as the settle time.
    #[async_test]
    async fn test_a_new_room_whose_creation_may_go_on_is_held() {
        let (own, other) = ("@example:localhost", "@other:example.org");
        let member = |key: &str, sender: &str, membership: &str| {
            let content = serde_json::json!({ "membership": membership });
            listed("m.room.member", key, sender, content)
        };
        let named =
            |name: &str| listed("m.room.name", "", own, serde_json::json!({ "name": name }));
        for (what, rule, more, name) in [
            ("nothing yet", "invite", vec![], Some("Tea")),
            ("a name nobody gave as such", "invite", vec![named("Tea")], None),
            ("another name", "invite", vec![named("Coffee")], Some("Tea")),
            ("somebody joined an open room", "public", vec![member(other, other, "join")], None),
            ("a knock", "knock", vec![member(other, other, "knock")], None),
            ("somebody else's invitation", "invite", vec![member(other, other, "invite")], None),
        ] {
            assert!(decided_by(state_so_far(rule, more), name).await.is_none(), "{what}");
        }
    }

    // Changed for Dirac: encryption in the state, in any form and wherever it
    // is listed, is never overruled by the end of the creation; an answer
    // that cannot be read decides nothing.
    #[async_test]
    async fn test_encryption_in_the_state_of_a_new_room_counts_before_all() {
        let own = "@example:localhost";
        let invited = listed(
            "m.room.member",
            "@other:example.org",
            own,
            serde_json::json!({ "membership": "invite" }),
        );
        let encryption = |content: serde_json::Value| listed("m.room.encryption", "", own, content);
        let usable = encryption(serde_json::json!({ "algorithm": "m.megolm.v1.aes-sha2" }));
        for more in [vec![usable.clone(), invited.clone()], vec![invited.clone(), usable]] {
            let decided = decided_by(state_so_far("invite", more), None).await.unwrap().unwrap();
            assert!(decided.is_encrypted());
        }
        // Redacted: never plaintext, and held.
        let redacted = vec![encryption(serde_json::json!({})), invited.clone()];
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = created_room(&server, &client, user_id!("@example:localhost"), Some(0)).await;
        client.room_created_here(room.room_id()).await.unwrap();
        server.mock_room_state_encryption().plain().mount().await;
        whole_state().respond_with(state_so_far("invite", redacted)).mount(server.server()).await;
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
        assert!(room.check_plain_dispatch().is_err());
        // One entry without a type.
        let broken = vec![invited, serde_json::json!({ "content": {} })];
        assert!(matches!(
            decided_by(state_so_far("invite", broken), None).await,
            Some(Err(Error::EncryptionHeld(crate::EncryptionHold::Checking)))
        ));
        assert!(matches!(
            decided_by(ResponseTemplate::new(500), None).await,
            Some(Err(Error::EncryptionHeld(crate::EncryptionHold::Checking)))
        ));
    }

    // Changed for Dirac: a homeserver that did not have the end of the
    // creation yet is asked again when sync brings it, not only after the
    // settle time.
    #[async_test]
    async fn test_a_new_room_is_asked_about_again_when_its_creation_shows() {
        let own = user_id!("@example:localhost");
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = created_room(&server, &client, own, Some(0)).await;
        client.room_created_here(room.room_id()).await.unwrap();
        client.room_created_with(room.room_id(), Some("Tea".to_owned()), None);
        whole_state()
            .respond_with(state_so_far("invite", vec![]))
            .up_to_n_times(1)
            .mount(server.server())
            .await;
        let name = listed("m.room.name", "", own.as_str(), serde_json::json!({ "name": "Tea" }));
        whole_state().respond_with(state_so_far("invite", vec![name])).mount(server.server()).await;
        let deciding = {
            let room = room.clone();
            tokio::spawn(async move { room.encryption_state_for_sending().await })
        };
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(!deciding.is_finished());
        assert_eq!(state_reads(&server).await, 1);
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room.room_id())
                    .add_state_event(EventFactory::new().sender(own).room_name("Tea")),
            )
            .await;
        let decided = timeout(deciding, Duration::from_secs(2)).await.unwrap().unwrap().unwrap();
        assert_eq!(decided, SendingEncryption::ConfirmedPlain);
        assert_eq!(state_reads(&server).await, 2);
        assert_eq!(encryption_reads(&server).await, 0);
    }

    // Changed for Dirac: the settle time ends at its deadline: then a fresh
    // "not found" lets the send go in plaintext, and the room is settled for
    // good.
    #[async_test]
    async fn test_a_negative_after_the_settle_time_sends_in_plaintext() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = created_room(&server, &client, user_id!("@example:localhost"), None).await;
        server.mock_room_state_encryption().plain().mount().await;
        whole_state().respond_with(state_so_far("invite", vec![])).mount(server.server()).await;
        client.room_protection(room.room_id()).await.unwrap();
        let started = Instant::now();
        client.set_settle_deadline(room.room_id(), started + Duration::from_millis(400)).await;
        let decided = room.encryption_state_for_sending().await.unwrap();
        assert_eq!(decided, SendingEncryption::ConfirmedPlain);
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert_eq!(state_reads(&server).await, 1);
        assert_eq!(encryption_reads(&server).await, 1);
        assert!(client.room_protection(room.room_id()).await.unwrap().settled);
        // Settled: the next send asks once and goes.
        room.encryption_state_for_sending().await.unwrap();
        assert_eq!(state_reads(&server).await, 1);
        assert_eq!(encryption_reads(&server).await, 2);
    }

    // Changed for Dirac: a homeserver that refuses to say whether the room is
    // encrypted, and says for how long, is not asked before: the send queue
    // keeps the wait.
    #[async_test]
    async fn test_the_wait_asked_for_a_question_about_encryption_is_kept() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        Mock::given(method("GET"))
            .and(path_regex(r"/state/m\.room\.encryption"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "errcode": "M_LIMIT_EXCEEDED", "error": "later", "retry_after_ms": 90_000,
            })))
            .up_to_n_times(1)
            .mount(server.server())
            .await;
        server.mock_room_state_encryption().plain().mount().await;
        client.send_queue().set_enabled(true).await;
        let queue = room.send_queue();
        let content = ruma::events::room::message::RoomMessageEventContent::text_plain("hi");
        queue.send(content.into()).await.unwrap();
        for _ in 0..1_000 {
            if !queue.is_enabled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let asked = queue.asked_to_wait();
        assert!(asked > Duration::from_secs(80), "the queue knows of the wait: {asked:?}");
        assert!(room.encryption_question_wait().unwrap() > Duration::from_secs(80));
        assert_eq!(encryption_reads(&server).await, 1);
        room.encryption_state_for_sending().await.unwrap();
        assert_eq!(room.encryption_question_wait(), None, "answered");
    }

    // Changed for Dirac: whether the homeserver refused to say whether the room
    // is encrypted, or was not reached: what the network failed is tried again
    // sooner.
    #[async_test]
    async fn test_a_refused_question_about_encryption_is_told_from_a_lost_one() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        Mock::given(method("GET"))
            .and(path_regex(r"/state/m\.room\.encryption"))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "errcode": "M_UNKNOWN", "error": "it failed at this",
            })))
            .up_to_n_times(1)
            .mount(server.server())
            .await;
        server.mock_room_state_encryption().plain().mount().await;
        assert!(!room.encryption_question_refused());
        room.encryption_state_for_sending().await.unwrap_err();
        assert!(room.encryption_question_refused());
        assert_eq!(room.encryption_question_wait(), None, "it named no time");
        room.encryption_state_for_sending().await.unwrap();
        assert!(!room.encryption_question_refused());
        // Its connection is lost.
        Mock::given(method("GET"))
            .and(path_regex(r"/state/m\.room\.encryption"))
            .respond_with_err(|_: &wiremock::Request| std::io::Error::other("cut"))
            .with_priority(1)
            .mount(server.server())
            .await;
        room.encryption_state_for_sending().await.unwrap_err();
        assert!(!room.encryption_question_refused());
    }

    // Changed for Dirac: each thing sent is decided with its own question;
    // a decision is never reused for the next one.
    #[async_test]
    async fn test_two_sends_ask_twice() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        room.encryption_state_for_sending().await.unwrap();
        room.encryption_state_for_sending().await.unwrap();
        assert_eq!(encryption_reads(&server).await, 2);
    }

    // Changed for Dirac: encryption that sync brings after the decision and
    // before the hand-over, or a requirement set meanwhile, stops the
    // plaintext at the last check.
    #[async_test]
    async fn test_a_positive_between_the_decision_and_the_hand_over_stops_plaintext() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        assert!(!room.encryption_state_for_sending().await.unwrap().is_encrypted());
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room.room_id()).add_state_event(
                    EventFactory::new().sender(user_id!("@alice:b.c")).room_encryption(),
                ),
            )
            .await;
        assert!(room.check_plain_dispatch().is_err());

        let other = server.sync_joined_room(&client, room_id!("!other:b.c")).await;
        assert!(!other.encryption_state_for_sending().await.unwrap().is_encrypted());
        client.require_room_encryption(other.room_id()).await.unwrap();
        assert!(other.check_plain_dispatch().is_err());
    }

    // Changed for Dirac: a question that fails (a homeserver error, a rate
    // limit, a body that cannot be read) never lets plaintext go: the send
    // waits, and goes once a question succeeds.
    #[async_test]
    async fn test_a_failed_question_holds_and_recovers() {
        for failure in [
            ResponseTemplate::new(500),
            ResponseTemplate::new(429).set_body_json(
                serde_json::json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "slow down" }),
            ),
            ResponseTemplate::new(404).set_body_string("not found"),
            ResponseTemplate::new(403)
                .set_body_json(serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "no" })),
            ResponseTemplate::new(200).set_body_string("{"),
        ] {
            let server = MatrixMockServer::new().await;
            let client = server.client_builder().build().await;
            let room = server.sync_default_joined_room(&client).await;
            {
                let _failing = server
                    .mock_room_state_encryption()
                    .respond_with(failure)
                    .mount_as_scoped()
                    .await;
                let decided = room.encryption_state_for_sending().await;
                assert!(
                    matches!(decided, Err(Error::EncryptionHeld(crate::EncryptionHold::Checking))),
                    "{decided:?}"
                );
            }
            server.mock_room_state_encryption().plain().mount().await;
            assert!(!room.encryption_state_for_sending().await.unwrap().is_encrypted());
        }
    }

    // Changed for Dirac: a room that must be encrypted never gets plaintext,
    // whatever the homeserver answers; it goes encrypted once its encryption
    // is known. One whose encryption event was redacted must be encrypted
    // too, and waits, since its settings cannot be used.
    #[async_test]
    async fn test_a_room_that_must_be_encrypted_never_goes_in_plaintext() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        client.require_room_encryption(room.room_id()).await.unwrap();
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room.room_id()).add_state_event(
                    EventFactory::new().sender(user_id!("@alice:b.c")).room_encryption(),
                ),
            )
            .await;
        assert!(room.encryption_state_for_sending().await.unwrap().is_encrypted());

        let redacted = room_id!("!redacted:b.c");
        let event: Raw<AnySyncStateEvent> = Raw::new(&serde_json::json!({
            "type": "m.room.encryption",
            "state_key": "",
            "content": {},
            "event_id": "$enc",
            "sender": "@alice:b.c",
            "origin_server_ts": 1,
            "unsigned": { "redacted_because": {
                "type": "m.room.redaction", "content": {}, "redacts": "$enc",
                "event_id": "$red", "sender": "@alice:b.c", "origin_server_ts": 2,
            } },
        }))
        .unwrap()
        .cast_unchecked();
        let redacted = server
            .sync_room(&client, JoinedRoomBuilder::new(redacted).add_state_event(event))
            .await;
        assert!(redacted.encryption_ever_seen());
        assert!(matches!(
            redacted.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
    }

    // Changed for Dirac: a room that replaces a room known here as encrypted
    // must be encrypted too, whatever the homeserver answers of it.
    #[async_test]
    async fn test_a_replacement_of_an_encrypted_room_never_goes_in_plaintext() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let old = room_id!("!old:b.c");
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(old).add_state_event(
                    EventFactory::new().sender(user_id!("@alice:b.c")).room_encryption(),
                ),
            )
            .await;
        let new = server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id!("!new:b.c")).add_state_event(
                    EventFactory::new()
                        .create(user_id!("@alice:b.c"), RoomVersionId::V11)
                        .predecessor(old),
                ),
            )
            .await;
        server.mock_room_state_encryption().plain().mount().await;
        assert!(matches!(
            new.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
        assert!(client.requires_room_encryption(new.room_id()));
    }

    // Changed for Dirac: a write of the room's encryption that may not have
    // arrived stays, and is finished by itself: after a rate limit it is
    // tried again when the homeserver says; a refusal ends it, and the room
    // stays required to be encrypted; a write taken ends it.
    #[async_test]
    async fn test_an_encryption_write_is_finished_by_itself() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        let content = serde_json::json!({ "algorithm": "m.megolm.v1.aes-sha2" });
        // Cut off before its answer: it may have arrived, or not.
        drop(client.begin_encryption_write(room.room_id(), content).await.unwrap());
        assert_eq!(
            client.rooms_with_encryption_writes().await.unwrap(),
            vec![room.room_id().to_owned()]
        );
        {
            let _limited = server
                .mock_set_room_state_encryption()
                .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                    "errcode": "M_LIMIT_EXCEEDED", "error": "slow down", "retry_after_ms": 1500,
                })))
                .mount_as_scoped()
                .await;
            assert_eq!(
                room.finish_encryption_write().await.unwrap(),
                EncryptionWriteFinished::Again(Some(Duration::from_millis(1500)))
            );
        }
        {
            let _refused =
                server
                    .mock_set_room_state_encryption()
                    .respond_with(ResponseTemplate::new(403).set_body_json(
                        serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "no" }),
                    ))
                    .expect(1)
                    .mount_as_scoped()
                    .await;
            assert_eq!(
                room.finish_encryption_write().await.unwrap(),
                EncryptionWriteFinished::Refused
            );
            assert_eq!(
                room.finish_encryption_write().await.unwrap(),
                EncryptionWriteFinished::Done
            );
        }
        assert!(client.rooms_with_encryption_writes().await.unwrap().is_empty());
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Refused))
        ));
    }

    // Changed for Dirac: writes of one room's encryption go one at a time,
    // and how one ends never lifts the room's requirement: a refusal that
    // comes after a write was taken, or after another write began, leaves
    // the room required to be encrypted, and three writes with the same
    // content at once end with none left on its way.
    #[async_test]
    async fn test_overlapping_encryption_writes_never_lift_the_requirement() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        let content = serde_json::json!({ "algorithm": "m.megolm.v1.aes-sha2" });
        // A refusal, as the homeserver answers it.
        let refused = {
            let _refusing =
                server
                    .mock_set_room_state_encryption()
                    .respond_with(ResponseTemplate::new(403).set_body_json(
                        serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "no" }),
                    ))
                    .mount_as_scoped()
                    .await;
            room.send_state_event_raw("m.room.encryption", "", content.clone())
                .with_request_config(RequestConfig::new().no_replay())
                .await
                .unwrap_err()
        };
        assert!(crate::encryption_write_refused(&refused));

        let first = client.begin_encryption_write(room.room_id(), content.clone()).await.unwrap();
        let second = {
            let client = client.clone();
            let room_id = room.room_id().to_owned();
            let content = content.clone();
            tokio::spawn(async move { client.begin_encryption_write(&room_id, content).await })
        };
        let third = {
            let client = client.clone();
            let room_id = room.room_id().to_owned();
            let content = content.clone();
            tokio::spawn(async move { client.begin_encryption_write(&room_id, content).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!second.is_finished() && !third.is_finished(), "the writes did not take turns");
        first.succeeded().await;
        second.await.unwrap().unwrap().failed(&refused).await;
        assert!(client.requires_room_encryption(room.room_id()));
        third.await.unwrap().unwrap().succeeded().await;
        assert!(client.rooms_with_encryption_writes().await.unwrap().is_empty());
        let protection = client.room_protection(room.room_id()).await.unwrap();
        assert!(protection.required && !protection.refused && protection.pending.is_none());
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
    }

    /// How many requests the homeserver got whose path holds `part`.
    async fn requests_to(server: &MatrixMockServer, part: &str) -> usize {
        server
            .server()
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| request.url.path().contains(part))
            .count()
    }

    // Changed for Dirac: a plaintext upload checks the room once more right
    // before its body goes, after every wait: this device turning encryption
    // on while the upload waits for the homeserver's upload limit stops it,
    // and nothing goes up.
    #[async_test]
    async fn test_a_requirement_set_while_an_upload_waits_stops_it_at_the_hand_over() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        Mock::given(method("GET"))
            .and(path_regex(r"media.*/config"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "m.upload.size": 1_000_000 }))
                    .set_delay(Duration::from_millis(600)),
            )
            .mount(server.server())
            .await;
        server.mock_upload().ok(ruma::mxc_uri!("mxc://b.c/plain")).mount().await;
        let uploading = {
            let room = room.clone();
            tokio::spawn(async move {
                room.upload_attachment(
                    "note.txt",
                    &mime::TEXT_PLAIN,
                    b"meet at the north gate".to_vec(),
                    AttachmentConfig::new(),
                    Default::default(),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(250)).await;
        client.require_room_encryption(room.room_id()).await.unwrap();
        let uploaded = uploading.await.unwrap();
        assert!(
            matches!(uploaded, Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))),
            "{uploaded:?}"
        );
        assert_eq!(requests_to(&server, "media/v3/upload").await, 0, "the plaintext file went up");
    }

    /// Mocks the question whether the room is encrypted: not, and the
    /// homeserver refuses everything for a moment right after the answers
    /// `closes` picks by their number, so that what goes next is held.
    async fn mock_plain_with_pauses(
        server: &MatrixMockServer,
        client: &Client,
        closes: impl Fn(usize) -> bool + Send + Sync + 'static,
    ) {
        let http = client.http_client().clone();
        let homeserver = client.homeserver();
        let asked = std::sync::atomic::AtomicUsize::new(0);
        server
            .mock_room_state_encryption()
            .respond_with(move |_: &wiremock::Request| {
                if closes(asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst)) {
                    let pause = br#"{ "retry_after_ms": 400 }"#;
                    http.answered(&homeserver, Instant::now(), 503, None, pause);
                }
                ResponseTemplate::new(404)
                    .set_body_json(serde_json::json!({ "errcode": "M_NOT_FOUND", "error": "no" }))
            })
            .mount()
            .await;
    }

    // Changed for Dirac: a message somebody waits for is prepared again for as
    // long as nothing of it could be sent, however often that happens; the
    // caller that tries again itself is told after a few times.
    #[async_test]
    async fn test_a_message_held_at_every_hand_over_goes_in_the_end() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        mock_plain_with_pauses(&server, &client, |asked| asked < 11).await;
        server.mock_room_send().ok(event_id!("$sent")).expect(1).mount().await;
        let content = serde_json::json!({ "msgtype": "m.text", "body": "hello" });
        let briefly = room.send_raw("m.room.message", content.clone()).held_briefly().await;
        assert!(
            matches!(briefly, Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))),
            "{briefly:?}"
        );
        assert_eq!(encryption_reads(&server).await, 5);
        room.send_raw("m.room.message", content).await.unwrap();
        assert_eq!(encryption_reads(&server).await, 12);
    }

    // Changed for Dirac: a message the homeserver refuses for a while goes once
    // that is over, or is told at once: when it takes longer than somebody
    // waits, or its sender tries again itself.
    #[async_test]
    async fn test_a_refused_message_waits_as_long_as_the_homeserver_asked() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        server.mock_room_send().ok(event_id!("$sent")).mount().await;
        let cases = [(1_500, false, true), (130_000, false, false), (1_500, true, false)];
        // The message itself, or the question about the room's encryption.
        for ((asked, briefly, goes), path) in cases
            .into_iter()
            .flat_map(|case| [(case, "/send/"), (case, r"/state/m\.room\.encryption")])
        {
            let refusal = serde_json::json!({
                "errcode": "M_LIMIT_EXCEEDED", "error": "Slow down", "retry_after_ms": asked,
            });
            Mock::given(path_regex(path))
                .respond_with(ResponseTemplate::new(429).set_body_json(refusal))
                .up_to_n_times(1)
                .with_priority(1)
                .mount(server.server())
                .await;
            let content = serde_json::json!({ "msgtype": "m.text", "body": "hello" });
            let mut sending =
                room.send_raw("m.room.message", content).with_request_config(RequestConfig::new());
            if briefly {
                sending = sending.held_briefly();
            }
            let started = Instant::now();
            let sent = sending.await;
            assert_eq!(sent.is_ok(), goes, "{path}: {sent:?}");
            if let Err(error) = &sent {
                let left = room.asked_to_wait(error).expect("asked");
                assert!(left <= Duration::from_millis(asked) && !left.is_zero());
            }
            assert_eq!(started.elapsed() >= Duration::from_millis(1_500), goes, "{path}");
        }
    }

    // Changed for Dirac: the wait for a refused message ends with the
    // client's requests, and there is none for a sender that wants no retries.
    #[async_test]
    async fn test_a_refused_message_does_not_outlast_the_requests_or_the_retries() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        Mock::given(path_regex("/send/"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "errcode": "M_LIMIT_EXCEEDED", "error": "Slow down", "retry_after_ms": 2_000,
            })))
            .mount(server.server())
            .await;
        for (config, ended) in
            [(RequestConfig::new().disable_retry(), false), (RequestConfig::new(), true)]
        {
            let content = serde_json::json!({ "msgtype": "m.text", "body": "hello" });
            let room = room.clone();
            let sending = tokio::spawn(async move {
                room.send_raw("m.room.message", content).with_request_config(config).await
            });
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(sending.is_finished(), !ended);
            client.http_client().end_requests(Duration::ZERO);
            let sent = tokio::time::timeout(Duration::from_millis(500), sending).await;
            sent.expect("it still waits").unwrap().unwrap_err();
            client.http_client().resume_requests();
            // The homeserver takes requests again.
            tokio::time::sleep(Duration::from_millis(1_600)).await;
        }
    }

    // Changed for Dirac: a file held after its thumbnail went up goes up in
    // the end, and the thumbnail once.
    #[async_test]
    async fn test_a_file_held_at_the_hand_over_keeps_its_thumbnail() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        mock_plain_with_pauses(&server, &client, |asked| asked == 1 || asked == 2).await;
        Mock::given(method("GET"))
            .and(path_regex(r"media.*/config"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "m.upload.size": 1_000_000 })),
            )
            .mount(server.server())
            .await;
        server.mock_upload().ok(ruma::mxc_uri!("mxc://b.c/plain")).mount().await;
        let config = AttachmentConfig::new().thumbnail(Some(Thumbnail {
            data: b"a small picture".to_vec(),
            content_type: mime::IMAGE_JPEG,
            height: ruma::uint!(10),
            width: ruma::uint!(10),
            size: ruma::uint!(15),
        }));
        room.upload_attachment(
            "picture.jpg",
            &mime::IMAGE_JPEG,
            b"a picture".to_vec(),
            config,
            Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(encryption_reads(&server).await, 4);
        assert_eq!(requests_to(&server, "media/v3/upload").await, 2);
    }

    // Changed for Dirac: whether a file goes in plaintext is decided after the
    // homeserver said how large it may be, not before that wait, and what was
    // decided is not gone by for long.
    #[async_test]
    async fn test_an_upload_is_decided_after_its_waits_and_for_seconds_only() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        Mock::given(method("GET"))
            .and(path_regex(r"media.*/config"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "m.upload.size": 1_000_000 })),
            )
            .mount(server.server())
            .await;
        server.mock_upload().ok(ruma::mxc_uri!("mxc://b.c/plain")).mount().await;
        server.mock_room_send().ok(ruma::event_id!("$file")).mount().await;
        room.send_attachment(
            "note.txt",
            &mime::TEXT_PLAIN,
            b"meet at the north gate".to_vec(),
            AttachmentConfig::new(),
        )
        .await
        .unwrap();
        let requests = server.server().received_requests().await.unwrap();
        let place = |part: &str| {
            requests.iter().position(|request| request.url.path().contains(part)).expect(part)
        };
        assert!(place("/config") < place("state/m.room.encryption"));
        assert!(place("state/m.room.encryption") < place("media/v3/upload"));

        let (_, decided) = room.decide_sending_encryption().await.unwrap();
        let guard = room.plain_dispatch_guard(decided);
        assert!(guard().is_some());
        tokio::time::sleep(Duration::from_millis(5_100)).await;
        assert!(guard().is_none(), "decided too long ago");
    }

    // Changed for Dirac: "not encrypted" is from when it was asked for: while
    // that was saved the device may have slept, or changed networks, and
    // encryption may have been turned on. It is asked again before anything
    // goes in plaintext.
    #[async_test]
    async fn test_a_room_is_asked_about_again_when_the_answer_is_old_once_it_is_saved() {
        for moved in [false, true] {
            let server = MatrixMockServer::new().await;
            let client = server
                .client_builder()
                .on_builder(|builder| builder.renew_http_clients_with(|| Some(Default::default())))
                .build()
                .await;
            let room = server.sync_default_joined_room(&client).await;
            // Every save waits for this.
            let saving = client.base_client().state_store_lock().lock().await;
            let plain = server.mock_room_state_encryption().plain().mount_as_scoped().await;
            let deciding = tokio::spawn({
                let room = room.clone();
                async move { room.encryption_state_for_sending().await }
            });
            while server
                .server()
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| !request.url.path().contains("m.room.encryption"))
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(plain);
            server.mock_room_state_encryption().encrypted().mount().await;
            if moved {
                client.http_client().renew_connections(true);
            } else {
                tokio::time::sleep(Duration::from_millis(5_100)).await;
            }
            drop(saving);
            assert!(deciding.await.unwrap().unwrap().is_encrypted(), "moved: {moved}");
        }
    }

    // Changed for Dirac: a room whose predecessor's tombstone names it, or
    // whose create event names a predecessor, must be encrypted when that
    // predecessor is; a link the other end contradicts is not followed. The
    // last check sees it too.
    #[async_test]
    async fn test_known_predecessors_through_tombstones_and_chains() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        server.mock_room_state_encryption().plain().mount().await;
        let old = room_id!("!old:b.c");
        let middle = room_id!("!middle:b.c");
        let new = room_id!("!new:b.c");
        let f = EventFactory::new().sender(user_id!("@alice:b.c"));
        // The old room is encrypted, and its tombstone names the middle one,
        // whose create event names nothing yet.
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(old)
                    .add_state_event(f.room_encryption())
                    .add_state_event(f.room_tombstone("upgraded", middle)),
            )
            .await;
        let middle_room = server.sync_joined_room(&client, middle).await;
        assert!(middle_room.check_plain_dispatch().is_err());
        assert!(matches!(
            middle_room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
        // A room replacing the middle one: two hops from the encrypted room.
        let new_room = server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(new).add_state_event(
                    f.create(user_id!("@alice:b.c"), RoomVersionId::V11).predecessor(middle),
                ),
            )
            .await;
        assert!(new_room.check_plain_dispatch().is_err());
        // A room claiming the old room as predecessor, which the old room's
        // tombstone contradicts: plain.
        let claimer = server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id!("!claimer:b.c")).add_state_event(
                    f.create(user_id!("@alice:b.c"), RoomVersionId::V11).predecessor(old),
                ),
            )
            .await;
        assert_eq!(
            claimer.encryption_state_for_sending().await.unwrap(),
            SendingEncryption::ConfirmedPlain
        );
    }

    // Changed for Dirac: an answer that holds no algorithm (an empty object,
    // or other fields) is no answer: it holds the message, binds nothing,
    // and a later "not found" lets the plain room send.
    #[async_test]
    async fn test_content_without_an_algorithm_binds_nothing() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        {
            let _empty = server
                .mock_room_state_encryption()
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .mount_as_scoped()
                .await;
            assert!(matches!(
                room.encryption_state_for_sending().await,
                Err(Error::EncryptionHeld(crate::EncryptionHold::Checking))
            ));
        }
        assert!(!client.requires_room_encryption(room.room_id()));
        server.mock_room_state_encryption().plain().mount().await;
        assert!(!room.encryption_state_for_sending().await.unwrap().is_encrypted());
    }

    // Changed for Dirac: a room seen encrypted stays required when it is
    // removed (forgotten, or dropped by the reconciliation of memberships):
    // after the account joins it again, a "not found" holds it.
    #[async_test]
    async fn test_a_room_seen_encrypted_stays_required_after_it_is_removed() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = room_id!("!gone:b.c");
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id).add_state_event(
                    EventFactory::new().sender(user_id!("@alice:b.c")).room_encryption(),
                ),
            )
            .await;
        // Never decided here: the requirement lives in the room's info only.
        client.base_client().forget_room(room_id).await.unwrap();
        assert!(client.get_room(room_id).is_none());
        let room = server.sync_joined_room(&client, room_id).await;
        server.mock_room_state_encryption().plain().mount().await;
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
    }

    // Changed for Dirac: an encryption event read from the room's history,
    // or as a single event, requires encryption at once, also when the sync
    // never brought it.
    #[async_test]
    async fn test_an_encryption_event_read_from_history_requires_encryption() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server
            .mock_room_messages()
            .ok(RoomMessagesResponseTemplate::default().events(vec![
                EventFactory::new()
                    .sender(user_id!("@alice:b.c"))
                    .room(room.room_id())
                    .room_encryption()
                    .into_raw_timeline(),
            ]))
            .mount()
            .await;
        room.messages(crate::room::MessagesOptions::backward()).await.unwrap();
        assert!(client.requires_room_encryption(room.room_id()));
        server.mock_room_state_encryption().plain().mount().await;
        assert!(room.check_plain_dispatch().is_err());
    }

    // Changed for Dirac: an event that must go encrypted and refers to a file
    // this client uploaded unencrypted is never sent: the file is attached
    // again. What the upload went up as travels with the event; one whose
    // upload is not known (queued by an older version) is refused when it
    // refers to unencrypted media, and goes on when its media is encrypted.
    #[async_test]
    async fn test_a_file_uploaded_in_plaintext_is_never_published_encrypted() {
        use matrix_sdk_base::store::LocalMediaStatus;
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id!("!sealed:b.c")).add_state_event(
                    EventFactory::new().sender(user_id!("@example:localhost")).room_encryption(),
                ),
            )
            .await;
        server.mock_room_send().ok(event_id!("$sent")).never().mount().await;
        let clear = serde_json::json!({
            "msgtype": "m.file", "body": "note.txt", "url": "mxc://b.c/plain",
            "info": { "thumbnail_url": "mxc://b.c/thumb" },
        });
        let encrypted = serde_json::json!({
            "msgtype": "m.file", "body": "note.txt",
            "file": { "url": "mxc://b.c/cipher", "v": "v2" },
        });
        for (content, status, refused) in [
            (&clear, LocalMediaStatus::Clear, true),
            (&clear, LocalMediaStatus::Unknown, true),
            (&encrypted, LocalMediaStatus::Unknown, false),
            (&encrypted, LocalMediaStatus::Encrypted, false),
        ] {
            let sent =
                room.send_raw("m.room.message", content.clone()).with_local_media(status).await;
            assert_eq!(
                matches!(sent, Err(Error::EncryptionHeld(crate::EncryptionHold::Reattach))),
                refused,
                "{status:?}: {sent:?}"
            );
        }
    }

    // Changed for Dirac: a requirement this client sets while a plaintext
    // request to the room is being handed over waits for that hand-over to
    // end, and every hand-over after it is refused: the two never miss each
    // other.
    #[async_test]
    async fn test_a_requirement_and_a_plaintext_hand_over_never_miss_each_other() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        let (state, decided) = room.decide_sending_encryption().await.unwrap();
        assert!(!state.is_encrypted());
        let guard = room.plain_dispatch_guard(decided);
        let handing_over = guard().expect("admitted");
        let requiring = {
            let client = client.clone();
            let room_id = room.room_id().to_owned();
            tokio::spawn(async move { client.require_room_encryption(&room_id).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!requiring.is_finished(), "the requirement did not wait for the hand-over");
        // Set in memory at once: nothing is admitted meanwhile.
        assert!(guard().is_none());
        drop(handing_over);
        timeout(requiring, Duration::from_secs(5)).await.unwrap().unwrap().unwrap();
        assert!(guard().is_none());
    }

    // Changed for Dirac: the encryption event in the state list of a context
    // read requires encryption at once.
    #[async_test]
    async fn test_an_encryption_event_in_a_context_read_requires_encryption() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        let f = EventFactory::new().sender(user_id!("@alice:b.c")).room(room.room_id());
        server
            .mock_room_event_context()
            .ok(crate::test_utils::mocks::RoomContextResponseTemplate::new(
                f.text_msg("hi").event_id(event_id!("$hi")).into_event(),
            )
            .state_events(vec![f.room_encryption().into_raw()]))
            .mount()
            .await;
        room.event_with_context(event_id!("$hi"), true, ruma::uint!(10), None).await.unwrap();
        assert!(client.requires_room_encryption(room.room_id()));
    }

    // Changed for Dirac: history and member lists, which a homeserver may
    // still be at work on after a gateway gave up on it, are asked for once,
    // whatever retries the caller allows.
    #[async_test]
    async fn test_history_and_member_lists_are_not_asked_for_again_after_a_gateway_timeout() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        for path in ["/messages$", "/context/", "/relations/", "/members$"] {
            Mock::given(method("GET"))
                .and(path_regex(path))
                .respond_with(ResponseTemplate::new(504))
                .expect(1)
                .mount(server.server())
                .await;
        }
        let config = RequestConfig::new().retry_limit(3);
        let event_id = event_id!("$hi");
        let mut page = super::MessagesOptions::backward();
        page.request_config = Some(config);
        room.messages(page).await.unwrap_err();
        room.event_with_context(event_id, true, ruma::uint!(0), Some(config)).await.unwrap_err();
        room.relations_with_config(event_id.to_owned(), RelationsOptions::default(), config)
            .await
            .unwrap_err();
        room.sync_members().await.unwrap_err();
    }

    // Changed for Dirac: the mark the store writes when it removes a room
    // seen encrypted is its own: a record the guards write later, from what
    // they held before, cannot take it back.
    #[async_test]
    async fn test_a_removed_room_stays_required_whatever_its_record_says_later() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = room_id!("!gone:b.c");
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id).add_state_event(
                    EventFactory::new().sender(user_id!("@alice:b.c")).room_encryption(),
                ),
            )
            .await;
        client.base_client().forget_room(room_id).await.unwrap();
        // A late write of a record taken before the removal.
        client
            .state_store()
            .set_custom_value(
                &matrix_sdk_base::store::room_protection_key(room_id),
                br#"{"v":2,"required":false,"settled":true}"#.to_vec(),
            )
            .await
            .unwrap();
        let room = server.sync_joined_room(&client, room_id).await;
        server.mock_room_state_encryption().plain().mount().await;
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))
        ));
    }

    // Changed for Dirac: a room that replaces one that must be encrypted is
    // made required itself, durably, when the link is known: after that, the
    // chain need not stay known.
    #[async_test]
    async fn test_a_replacement_inherits_the_requirement_durably() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let old = room_id!("!old:b.c");
        let new = room_id!("!new:b.c");
        server.sync_joined_room(&client, old).await;
        client.require_room_encryption(old).await.unwrap();
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(new).add_state_event(
                    EventFactory::new()
                        .create(user_id!("@alice:b.c"), RoomVersionId::V11)
                        .predecessor(old),
                ),
            )
            .await;
        client.propagate_encryption_requirements().await.unwrap();
        let kept = client
            .state_store()
            .get_custom_value(&matrix_sdk_base::store::room_protection_key(new))
            .await
            .unwrap()
            .expect("the replacement's record");
        let kept: serde_json::Value = serde_json::from_slice(&kept).unwrap();
        assert_eq!(kept["required"], true);
    }

    // Changed for Dirac: a room this one replaces, learned while its question
    // was on its way, makes the decision start again with that room's record
    // read: the negative answer is not taken.
    #[async_test]
    async fn test_a_predecessor_learned_during_the_question_is_taken() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let old = room_id!("!old:b.c");
        let room = server.sync_joined_room(&client, room_id!("!new:b.c")).await;
        server.sync_joined_room(&client, old).await;
        client.require_room_encryption(old).await.unwrap();
        server
            .mock_room_state_encryption()
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(serde_json::json!({ "errcode": "M_NOT_FOUND", "error": "no" }))
                    .set_delay(Duration::from_millis(600)),
            )
            .mount()
            .await;
        let deciding = {
            let room = room.clone();
            tokio::spawn(async move { room.encryption_state_for_sending().await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The old room's tombstone names this one.
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(old).add_state_event(
                    EventFactory::new()
                        .sender(user_id!("@alice:b.c"))
                        .room_tombstone("upgraded", room.room_id()),
                ),
            )
            .await;
        let decided = deciding.await.unwrap();
        assert!(
            matches!(decided, Err(Error::EncryptionHeld(crate::EncryptionHold::Waiting))),
            "{decided:?}"
        );
    }

    // Changed for Dirac: what the takeover of older records could not read
    // holds the rooms it may concern until it can be read: the room whose
    // state could not be read, or every room while the older list could not.
    #[async_test]
    async fn test_what_the_takeover_could_not_read_holds_its_rooms() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        server.mock_room_state_encryption().plain().mount().await;
        client.prepare_encryption_protection().await.unwrap();
        client
            .locks()
            .encryption_guards
            .lock()
            .unwrap()
            .unverified
            .insert(room.room_id().to_owned());
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Storage))
        ));
        {
            let mut guards = client.locks().encryption_guards.lock().unwrap();
            guards.unverified.clear();
            guards.legacy_list_pending = true;
        }
        assert!(matches!(
            room.encryption_state_for_sending().await,
            Err(Error::EncryptionHeld(crate::EncryptionHold::Storage))
        ));
    }

    // Changed for Dirac: the settle time of a room created here counts from
    // when this device first knew the room, not from when its creation
    // answered.
    #[async_test]
    async fn test_the_settle_time_counts_from_the_first_sight_of_the_room() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_default_joined_room(&client).await;
        let first = room.first_seen_ms().expect("known since the sync");
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.room_created_here(room.room_id()).await.unwrap();
        assert_eq!(client.room_protection(room.room_id()).await.unwrap().seen_at, Some(first));
    }

    // Changed for Dirac: a homeserver slow to say how old a room is never
    // keeps the question open long.
    #[async_test]
    async fn test_the_age_of_a_room_is_asked_for_within_a_bound() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_room(&client, JoinedRoomBuilder::new(room_id!("!v12:b.c"))).await;
        Mock::given(method("GET"))
            .and(path_regex(r"/event/"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .mount(server.server())
            .await;
        let started = Instant::now();
        assert!(room.create_event_age().await.is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A room with a member whose devices are to be asked for, and what the
    /// homeserver answers the sync's request for them, once.
    #[cfg(feature = "e2e-encryption")]
    async fn room_asking_for_devices(
        server: &MatrixMockServer,
        answer: ResponseTemplate,
    ) -> (Client, Room) {
        let (alice, bob) = (user_id!("@alice:b.c"), user_id!("@bob:b.c"));
        server.mock_crypto_endpoints_preset().await;
        let client =
            server.client_builder_for_crypto_end_to_end(alice, device_id!("ALICE")).build().await;
        let f = EventFactory::new().sender(bob);
        let room = JoinedRoomBuilder::new(room_id!("!devices:b.c")).add_state_event(f.member(bob));
        let room = server.sync_room(&client, room).await;
        client.update_tracked_users_for_testing([bob]).await;
        Mock::given(path_regex(r"/keys/query$"))
            .respond_with(answer)
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server.server())
            .await;
        (client, room)
    }

    /// A key query of the sync that failed, or was dropped, is not waited for
    /// by the next message.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_key_query_the_sync_lost_is_not_waited_for() {
        for (status, delay) in [(500, 0), (200, 60)] {
            let server = MatrixMockServer::new().await;
            let answer = ResponseTemplate::new(status)
                .set_body_json(serde_json::json!({}))
                .set_delay(Duration::from_secs(delay));
            let (client, room) = room_asking_for_devices(&server, answer).await;
            let sent = timeout(client.send_outgoing_requests(), Duration::from_secs(2)).await;
            assert_eq!(sent.is_err(), delay > 0);

            let until = Instant::now() + crate::http_client::LONGEST_LOCKED_WAIT;
            let asked = room.query_keys_for_untracked_or_dirty_users(
                until,
                crate::client::absence::Waits::Ahead,
            );
            timeout(asked, Duration::from_secs(5)).await.expect("nothing is in flight").unwrap();
        }
    }

    /// A key query on its way is waited for no longer than whoever waits may
    /// hold what it holds.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_key_query_on_its_way_is_waited_for_within_the_limit() {
        let server = MatrixMockServer::new().await;
        let answer = ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({}))
            .set_delay(Duration::from_secs(60));
        let (client, room) = room_asking_for_devices(&server, answer).await;
        let start = Instant::now();
        let limit = Duration::from_secs(1);
        let asking = async {
            // The sync's request goes first.
            matrix_sdk_common::sleep::sleep(Duration::from_millis(300)).await;
            timeout(
                room.query_keys_for_untracked_or_dirty_users(
                    start + limit,
                    crate::client::absence::Waits::Ahead,
                ),
                Duration::from_secs(6),
            )
            .await
            .expect("the limit holds")
            .unwrap();
            start.elapsed()
        };
        let sync = client.send_outgoing_requests();
        let waited = tokio::select! {
            waited = asking => waited,
            _ = sync => panic!("the sync's request is still on its way"),
        };
        assert!(waited >= limit, "it is waited for: {waited:?}");
    }

    // Changed for Dirac: the observer of redactions is waited for before
    // the request goes and before `Room::redact` returns, and is told how
    // the homeserver answered.
    #[async_test]
    async fn test_a_redaction_observer_is_waited_for_and_told_the_answer() {
        use std::sync::{Arc, Mutex};

        use ruma::{EventId, RoomId, TransactionId};

        use super::{RedactionObserver, RedactionOutcome};

        #[derive(Default)]
        struct Told(Mutex<Vec<String>>);

        impl RedactionObserver for Told {
            fn sending<'a>(
                &'a self,
                _room_id: &'a RoomId,
                event_id: &'a EventId,
                _txn_id: &'a TransactionId,
            ) -> matrix_sdk_common::BoxFuture<'a, Result<(), String>> {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    self.0.lock().unwrap().push(format!("sending {event_id}"));
                    Ok(())
                })
            }

            fn answered<'a>(
                &'a self,
                _txn_id: &'a TransactionId,
                outcome: RedactionOutcome,
            ) -> matrix_sdk_common::BoxFuture<'a, ()> {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    self.0.lock().unwrap().push(format!("answered {outcome:?}"));
                })
            }
        }

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_joined_room(&client, room_id!("!redact:b.c")).await;
        let told = Arc::new(Told::default());
        client.set_redaction_observer(Some(told.clone()));

        server
            .mock_room_redact()
            .match_event_id(event_id!("$taken"))
            .ok(event_id!("$redaction"))
            .mock_once()
            .mount()
            .await;
        server
            .mock_room_redact()
            .match_event_id(event_id!("$refused"))
            .respond_with(ResponseTemplate::new(403).set_body_json(
                serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "not yours" }),
            ))
            .mock_once()
            .mount()
            .await;

        room.redact(event_id!("$taken"), None, None).await.unwrap();
        assert_eq!(
            *told.0.lock().unwrap(),
            ["sending $taken".to_owned(), "answered Accepted".to_owned()]
        );
        room.redact(event_id!("$refused"), None, None).await.unwrap_err();
        assert_eq!(
            told.0.lock().unwrap()[2..],
            ["sending $refused".to_owned(), "answered Refused".to_owned()]
        );
    }

    // Changed for Dirac: a redaction its observer could not write down is
    // not sent: `Room::redact` fails, the homeserver is never asked, and
    // there is no answer to tell.
    #[async_test]
    async fn test_a_redaction_its_observer_refuses_is_not_sent() {
        use std::sync::{Arc, Mutex};

        use ruma::{EventId, RoomId, TransactionId};

        use super::{RedactionObserver, RedactionOutcome};

        #[derive(Default)]
        struct Refusing(Mutex<Vec<String>>);

        impl RedactionObserver for Refusing {
            fn sending<'a>(
                &'a self,
                _room_id: &'a RoomId,
                event_id: &'a EventId,
                _txn_id: &'a TransactionId,
            ) -> matrix_sdk_common::BoxFuture<'a, Result<(), String>> {
                Box::pin(async move {
                    self.0.lock().unwrap().push(format!("sending {event_id}"));
                    Err("could not write it down".to_owned())
                })
            }

            fn answered<'a>(
                &'a self,
                _txn_id: &'a TransactionId,
                outcome: RedactionOutcome,
            ) -> matrix_sdk_common::BoxFuture<'a, ()> {
                Box::pin(async move {
                    self.0.lock().unwrap().push(format!("answered {outcome:?}"));
                })
            }
        }

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_joined_room(&client, room_id!("!redact:b.c")).await;
        let refusing = Arc::new(Refusing::default());
        client.set_redaction_observer(Some(refusing.clone()));
        server.mock_room_redact().ok(event_id!("$redaction")).never().mount().await;

        room.redact(event_id!("$kept"), None, None).await.unwrap_err();
        assert_eq!(*refusing.0.lock().unwrap(), ["sending $kept".to_owned()]);
        let asked = server
            .server()
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| request.url.path().contains("/redact/"))
            .count();
        assert_eq!(asked, 0, "the homeserver was asked");
    }
}

/// Told of each redaction [`Room::redact`] sends, as it happens: a client
/// that keeps something derived from events (a search index) learns of a
/// redaction before the homeserver has it, and whether it took it, whatever
/// sent it (the send queue, a reaction's removal, a send aborted too late).
/// Each call is awaited: the request goes only once `sending` is done, and
/// `Room::redact` returns, and the send queue retires its request, only once
/// `answered` is, so that the observer can write each down first.
pub trait RedactionObserver: SendOutsideWasm + SyncOutsideWasm {
    /// `event_id` of `room_id` is about to be redacted, as `txn_id`. An
    /// error keeps it from being sent: [`Room::redact`] fails without
    /// sending it.
    fn sending<'a>(
        &'a self,
        room_id: &'a RoomId,
        event_id: &'a EventId,
        txn_id: &'a TransactionId,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// The redaction sent as `txn_id` was answered.
    fn answered<'a>(
        &'a self,
        txn_id: &'a TransactionId,
        outcome: RedactionOutcome,
    ) -> BoxFuture<'a, ()>;
}

/// How the homeserver answered a redaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedactionOutcome {
    /// It took it.
    Accepted,
    /// It refused it: it will not apply.
    Refused,
    /// No answer that says: it may have applied.
    Unknown,
}
