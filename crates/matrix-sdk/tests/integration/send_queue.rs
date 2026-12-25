// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
use std::{assert_matches, ops::Not as _, sync::Arc, time::Duration};

use as_variant::as_variant;
use eyeball_im::VectorDiff;
use futures_util::FutureExt as _;
#[cfg(feature = "unstable-msc4274")]
use matrix_sdk::attachment::{GalleryConfig, GalleryItemInfo};
use matrix_sdk::{
    Client, MemoryStore, QueueWedgeError, ThreadingSupport, assert_let_timeout,
    attachment::{AttachmentConfig, AttachmentInfo, BaseImageInfo, Thumbnail},
    authentication::matrix::MatrixSession,
    config::StoreConfig,
    event_cache::RoomEventCacheUpdate,
    media::{MediaFormat, MediaRequestParameters, MediaThumbnailSettings},
    room::{MessagesOptions, RelationsOptions, reply::Reply},
    send_queue::{
        AbstractProgress, GIVEN_UP, LocalEcho, LocalEchoContent, RoomSendQueue, RoomSendQueueError,
        RoomSendQueueStorageError, RoomSendQueueUpdate, SendHandle, SendQueueUpdate,
    },
    store::RoomLoadSettings,
    sync::RoomUpdate,
    test_utils::{
        client::{mock_session_meta, mock_session_tokens_with_refresh},
        mocks::{
            MatrixMock, MatrixMockServer, RoomContextResponseTemplate, RoomMessagesResponseTemplate,
            RoomRelationsResponseTemplate,
        },
    },
};
use matrix_sdk_base::{
    deserialized_responses::TimelineEvent,
    event_cache::store::ControlledMemoryStore,
    media::store::{IgnoreMediaRetentionPolicy, MediaStore as _, MemoryMediaStore},
    store::{
        ChildTransactionId, DependentQueuedRequest, DependentQueuedRequestKind, DynStateStore,
        IntoStateStore as _, SentMediaInfo, SentRequestKey, SerializableEventContent,
        StateStore as _,
    },
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
use matrix_sdk_test::{
    InvitedRoomBuilder, JoinedRoomBuilder, KnockedRoomBuilder, LeftRoomBuilder, TestRoom, User,
    async_test, event_factory::EventFactory,
};
#[cfg(feature = "unstable-msc4274")]
use ruma::events::room::message::GalleryItemType;
use ruma::{
    EventId, MilliSecondsSinceUnixEpoch, MxcUri, OwnedEventId, OwnedTransactionId, TransactionId,
    UserId, event_id,
    events::{
        AnyMessageLikeEventContent, AnySyncMessageLikeEvent, AnySyncTimelineEvent,
        AnyTimelineEvent, Mentions, MessageLikeEventContent as _,
        poll::unstable_start::{
            NewUnstablePollStartEventContent, UnstablePollAnswer, UnstablePollAnswers,
            UnstablePollStartContentBlock, UnstablePollStartEventContent,
        },
        reaction::ReactionEventContent,
        relation::{Annotation, Thread},
        room::{
            MediaSource,
            message::{
                AddMentions, ImageMessageEventContent, MessageType, Relation, ReplyWithinThread,
                RoomMessageEventContent, TextMessageEventContent,
            },
        },
    },
    mxc_uri, owned_event_id, owned_mxc_uri, owned_user_id, room_id,
    serde::Raw,
    uint, user_id,
};
use serde_json::json;
use strass::assert_let;
use tokio::{
    sync::{Mutex, broadcast::Receiver},
    task::yield_now,
    time::{sleep, timeout},
};
use wiremock::{
    Mock, Request, ResponseTemplate,
    matchers::{method, path},
};

/// Queues an attachment whenever the actual data/mime type etc. don't matter.
///
/// Returns the filename, for sanity check purposes.
async fn queue_attachment_no_thumbnail(q: &RoomSendQueue) -> (SendHandle, &'static str) {
    let filename = "surprise.jpeg.exe";
    let content_type = mime::IMAGE_JPEG;
    let data = b"hello world".to_vec();
    let config = AttachmentConfig::new().info(AttachmentInfo::Image(BaseImageInfo {
        height: Some(uint!(13)),
        width: Some(uint!(37)),
        size: Some(uint!(42)),
        ..Default::default()
    }));
    let handle = q
        .send_attachment(filename, content_type, data, config)
        .await
        .expect("queuing the attachment works");
    (handle, filename)
}

/// Queues an attachment whenever the actual data/mime type etc. don't matter,
/// along with a thumbnail.
///
/// Returns the filename, for sanity check purposes.
async fn queue_attachment_with_thumbnail(q: &RoomSendQueue) -> (SendHandle, &'static str) {
    let filename = "surprise.jpeg.exe";
    let content_type = mime::IMAGE_JPEG;
    let data = b"hello world".to_vec();

    let thumbnail = Thumbnail {
        data: b"thumbnail".to_vec(),
        content_type: content_type.clone(),
        height: uint!(13),
        width: uint!(37),
        size: uint!(42),
    };

    let config = AttachmentConfig::new().thumbnail(Some(thumbnail)).info(AttachmentInfo::Image(
        BaseImageInfo {
            height: Some(uint!(13)),
            width: Some(uint!(37)),
            size: Some(uint!(42)),
            ..Default::default()
        },
    ));

    let handle = q
        .send_attachment(filename, content_type, data, config)
        .await
        .expect("queuing the attachment works");

    // Let the background task pick up the request.
    yield_now().await;

    (handle, filename)
}

fn mock_jpeg_upload<'a>(
    mock: &'a MatrixMockServer,
    mxc: &MxcUri,
    lock: Arc<Mutex<()>>,
) -> MatrixMock<'a> {
    let mxc = mxc.to_owned();
    mock.mock_upload().expect_mime_type("image/jpeg").respond_with(move |_req: &Request| {
        // Wait for the signal from the main task that we can process this
        // query.
        let mock_lock = lock.clone();
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                drop(mock_lock.lock().await);
            });
        })
        .join()
        .unwrap();
        ResponseTemplate::new(200).set_body_json(json!({
          "content_uri": mxc
        }))
    })
}

/// Mocks the sent image event whose attachment the edit replaces; the send
/// queue reads it before queuing.
async fn mock_edited_image_event(
    mock: &MatrixMockServer,
    own_user_id: &UserId,
    edited_event_id: &EventId,
) {
    let f = EventFactory::new();
    mock.mock_room_event()
        .match_event_id()
        .ok(f
            .image("original.jpeg".to_owned(), owned_mxc_uri!("mxc://sdk.rs/original"))
            .sender(own_user_id)
            .event_id(edited_event_id)
            .into())
        .mock_once()
        .mount()
        .await;
}

// A macro to assert on a stream of `RoomSendQueueUpdate`s.
macro_rules! assert_update {
    // Check the next stream event is a local echo for an uploaded media.
    // Returns a tuple of (transaction_id, send_handle, room_message).
    (($global_watch:ident, $watch:ident) => local echo event) => {{
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
                content: LocalEchoContent::Event {
                    serialized_event,
                    send_handle,
                    // New local echoes should always start as not wedged.
                    send_error: None,
                },
                transaction_id: txn,
            }))) = timeout(Duration::from_secs(1), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::NewLocalEvent(_), .. }));

        let content = serialized_event.deserialize().unwrap();
        assert_let!(AnyMessageLikeEventContent::RoomMessage(room_message) = content);

        (txn, send_handle, room_message)
    }};

    // Changed for Dirac: an edit saved while its event was being sent is
    // announced as a new local echo once the event is sent and the edit is
    // queued for real. Returns the edit's transaction id.
    (($global_watch:ident, $watch:ident) => promoted edit) => {{
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
                content: LocalEchoContent::Event { send_error: None, .. },
                transaction_id: txn,
            }))) = timeout(Duration::from_secs(1), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::NewLocalEvent(_), .. }));
        txn
    }};

    // Check the next stream event is a local echo for a message with the
    // content $body. Returns a tuple of (transaction_id, send_handle).
    (($global_watch:ident, $watch:ident) => local echo { body = $body:expr }) => {{
        let (txn, send_handle, room_message) = assert_update!(($global_watch, $watch) => local echo event);
        assert_eq!(room_message.body(), $body);
        (txn, send_handle)
    }};

    // Check the next stream event is a notification about an uploaded media.
    (($global_watch:ident, $watch:ident) => uploaded { related_to = $related_to:expr, mxc = $mxc:expr }) => {{
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::MediaUpload {
                related_to,
                file,
                ..
            })) = timeout(Duration::from_secs(1), $watch.recv()).await
        );

        assert_eq!(related_to, $related_to);
        assert_let!(Some(MediaSource::Plain(mxc)) = file);
        assert_eq!(mxc, $mxc);
    }};

    // Check the next stream events communicate upload progress and finally the uploaded media.
    (($global_watch:ident, $watch:ident) => uploaded_with_progress {
        related_to = $related_to:expr,
        mxc = $mxc:expr,
        index = $index:expr,
        progress_start = $progress_start:expr,
        progress_end = $progress_end:expr,
        progress_total = $progress_total:expr
    }) => {{
        let mut prev_progress: Option<AbstractProgress> = None;

         loop {
            assert_let!(
                Ok(Ok(RoomSendQueueUpdate::MediaUpload {
                    related_to,
                    file,
                    index,
                    progress, ..
                })) = timeout(Duration::from_secs(1), $watch.recv()).await
            );

            assert_eq!(related_to, $related_to, "related transaction doesn't match");
            assert_eq!(index, $index, "related index doesn't match");

            if let Some(progress_start) = $progress_start {
                assert!(progress.current >= progress_start, "current progress is more than the progress start");
            }
            assert!(progress.current <= $progress_end, "current progress is more than the progress end");
            assert_eq!(progress.total, $progress_total, "total progress doesn't match");
            if let Some(prev_progress) = prev_progress {
                assert!(progress.current >= prev_progress.current, "progress is not increasing");
            }
            prev_progress = Some(progress);

            if let Some(MediaSource::Plain(mxc)) = file {
                assert_eq!(progress.current, $progress_end, "final progress isn't the progress end");
                assert_eq!(mxc, $mxc, "mxc URI doesn't match");
                break;
            }
        }
    }};

    // Check the next stream event is a local echo for a reaction with the
    // content $key which applies to the local echo with transaction id $parent.
    (($global_watch:ident, $watch:ident) => local reaction { key = $key:expr, parent = $parent_txn_id:expr }) => {{
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
                content: LocalEchoContent::React {
                    key,
                    applies_to,
                    send_handle: _,
                },
                transaction_id: txn,
            }))) = timeout(Duration::from_secs(1), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::NewLocalEvent { .. }, .. }));

        assert_eq!(key, $key);
        assert_eq!(applies_to, $parent_txn_id);

        txn
    }};

    // Check the next stream event is a local echo for a redaction of an event with ID $redacts and reason $reason.
    (($global_watch:ident, $watch:ident) => local echo redaction { redacts = $redacts:expr, reason = $reason:expr }) => {{
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
                content: LocalEchoContent::Redaction {
                    redacts,
                    reason,
                    send_handle: _,
                    send_error: _,
                },
                transaction_id: txn,
            }))) = timeout(Duration::from_secs(1), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::NewLocalEvent { .. }, .. }));

        assert_eq!(redacts, $redacts);
        assert_eq!(reason, $reason);

        txn
    }};

    // Check the next stream event is an edit event, and that the transaction id
    // is the one we expect.
    (($global_watch:ident, $watch:ident) => edit local echo { txn = $transaction_id:expr }) => {{
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::ReplacedLocalEvent {
                transaction_id: txn,
                new_content: serialized_event,
            })) = timeout(Duration::from_secs(1), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::ReplacedLocalEvent { .. }, .. }));

        assert_eq!(txn, $transaction_id);

        let content = serialized_event.deserialize().unwrap();
        assert_let!(AnyMessageLikeEventContent::RoomMessage(_msg) = content);

        _msg
    }};

    // Check the next stream event is an edit for a local echo with the content
    // $body, and that the transaction id is the one we expect.
    (($global_watch:ident, $watch:ident) => edit { body = $body:expr, txn = $transaction_id:expr }) => {{
        let msg = assert_update!(($global_watch, $watch) => edit local echo { txn = $transaction_id });
        assert_eq!(msg.body(), $body);
    }};

    // Check the next stream event is a retry event, with optional checks on txn=$txn
    (($global_watch:ident, $watch:ident) => retry { $(txn=$txn:expr)? }) => {
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::RetryEvent { transaction_id: _txn })) =
                timeout(Duration::from_secs(1), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::RetryEvent { .. }, .. }));

        $(assert_eq!(_txn, $txn);)?
    };

    // Check the next stream event is a sent event, with optional checks on
    // txn=$txn and event_id=$event_id.
    (($global_watch:ident, $watch:ident) => sent { $(txn=$txn:expr,)? $(event_id=$event_id:expr)? }) => {
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::SentEvent { event_id: _event_id, transaction_id: _txn })) =
                timeout(Duration::from_secs(1), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::SentEvent { .. }, .. }));

        $(assert_eq!(_event_id, $event_id);)?
        $(assert_eq!(_txn, $txn);)?
    };

    // Check the next stream event is a send error, with optional assertions on
    // the recoverable status and transaction id.
    //
    // Returns the error for additional checks.
    (($global_watch:ident, $watch:ident) => error { $(recoverable=$recoverable:expr,)? $(txn=$txn:expr)? }) => {{
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::SendError { transaction_id: _txn, error, is_recoverable: _is_recoverable })) =
                timeout(Duration::from_secs(10), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::SendError { .. }, .. }));

        $(assert_eq!(_txn, $txn);)?
        $(assert_eq!(_is_recoverable, $recoverable);)?

        error
    }};

    // Check the next stream event is a cancelled local echo for the given transaction id.
    (($global_watch:ident, $watch:ident) => cancelled { txn = $txn:expr }) => {{
        assert_let!(
            Ok(Ok(RoomSendQueueUpdate::CancelledLocalEvent { transaction_id: txn })) =
                timeout(Duration::from_secs(10), $watch.recv()).await
        );
        assert_matches!($global_watch.recv().await, Ok(SendQueueUpdate { update: RoomSendQueueUpdate::CancelledLocalEvent { .. }, .. }));

        assert_eq!(txn, $txn);
    }};
}

#[async_test]
async fn test_cant_send_invited_room() {
    let mock = MatrixMockServer::new().await;

    // When I'm invited to a room,
    let client = mock.client_builder().build().await;
    let room = mock.sync_room(&client, InvitedRoomBuilder::default()).await;

    // I can't send message to it with the send queue.
    assert_matches!(
        room.send_queue().send(RoomMessageEventContent::text_plain("Hello, World!").into()).await,
        Err(RoomSendQueueError::RoomNotJoined)
    );
}

#[async_test]
async fn test_cant_send_left_room() {
    let mock = MatrixMockServer::new().await;

    // When I've left a room,
    let client = mock.client_builder().build().await;
    let room = mock.sync_room(&client, LeftRoomBuilder::default()).await;

    // I can't send message to it with the send queue.
    assert_matches!(
        room.send_queue()
            .send(RoomMessageEventContent::text_plain("Farewell, World!").into())
            .await,
        Err(RoomSendQueueError::RoomNotJoined)
    );
}

#[async_test]
async fn test_cant_send_knocked_room() {
    let mock = MatrixMockServer::new().await;

    // When I've knocked into a room,
    let client = mock.client_builder().build().await;
    let room = mock.sync_room(&client, KnockedRoomBuilder::default()).await;

    // I can't send message to it with the send queue.
    assert_matches!(
        room.send_queue()
            .send(RoomMessageEventContent::text_plain("Farewell, World!").into())
            .await,
        Err(RoomSendQueueError::RoomNotJoined)
    );
}

#[async_test]
async fn test_nothing_sent_when_disabled() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    // When I disable the send queue,
    let event_id = event_id!("$1");
    mock.mock_room_send().ok(event_id).expect(0).mount().await;

    client.send_queue().set_enabled(false).await;

    // A message is queued, but never sent.
    room.send_queue()
        .send(RoomMessageEventContent::text_plain("Hello, World!").into())
        .await
        .unwrap();

    // But I can still send it with room.send().
    mock.verify_and_reset().await;

    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id).expect(1).mount().await;

    let result = room.send(RoomMessageEventContent::text_plain("Hello, World!")).await.unwrap();
    assert_eq!(result.response.event_id, event_id);
}

// Changed for Dirac: whoever sends something waits for the homeserver: one that
// is left alone for a while, being away, is asked at once if it is back.
#[async_test]
async fn test_sending_wants_the_syncs() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    client.send_queue().set_enabled(false).await;

    let wanted = client.next_sync_want();
    assert!(wanted.now_or_never().is_none());

    let wanted = client.next_sync_want();
    let handle = room
        .send_queue()
        .send(RoomMessageEventContent::text_plain("Hello, World!").into())
        .await
        .unwrap();
    assert!(wanted.now_or_never().is_some(), "after a message");

    let wanted = client.next_sync_want();
    handle.abort().await.unwrap();
    assert!(wanted.now_or_never().is_none(), "nothing is sent");

    let wanted = client.next_sync_want();
    room.send_queue().redact(event_id!("$1").to_owned(), None).await.unwrap();
    assert!(wanted.now_or_never().is_some(), "after a deletion");
}

#[async_test]
async fn test_smoke() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    // When the queue is enabled and I send message in some order, it does send
    // it.
    let event_id = event_id!("$1");

    let lock = Arc::new(Mutex::new(()));
    let lock_guard = lock.lock().await;

    let mock_lock = lock.clone();

    mock.mock_room_state_encryption().plain().mount().await;

    mock.mock_room_send()
        .respond_with(move |_req: &Request| {
            // Wait for the signal from the main thread that we can process this
            // query.
            let mock_lock = mock_lock.clone();
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    drop(mock_lock.lock().await);
                });
            })
            .join()
            .unwrap();

            ResponseTemplate::new(200).set_body_json(json!({
                "event_id": "$1",
            }))
        })
        .expect(1)
        .mount()
        .await;

    let send_handle =
        room.send_queue().send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();
    let txn0 = send_handle.transaction_id();

    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "1" });
    assert_eq!(txn0, txn1);

    {
        let (local_echoes, _) = q.subscribe().await.unwrap();

        assert_eq!(local_echoes.len(), 1);
        assert_eq!(local_echoes[0].transaction_id, txn1);
    }

    assert!(watch.is_empty());

    drop(lock_guard);

    assert_update!((global_watch, watch) => sent { txn = txn1, event_id = event_id });

    assert!(watch.is_empty());
}

#[async_test]
async fn test_smoke_raw() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    // When the queue is enabled and I send message in some order, it does send
    // it.
    let event_id = event_id!("$1");

    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id).mount().await;

    let json_content = r#"{"baguette": 42}"#.to_owned();
    let event = Raw::from_json_string(json_content.clone()).unwrap();
    room.send_queue().send_raw(event, "m.room.frenchie".to_owned()).await.unwrap();

    assert_let!(
        Ok(Ok(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
            content: LocalEchoContent::Event { serialized_event, .. },
            transaction_id: txn1,
        }))) = timeout(Duration::from_secs(1), watch.recv()).await
    );
    assert_matches!(
        global_watch.recv().await,
        Ok(SendQueueUpdate { update: RoomSendQueueUpdate::NewLocalEvent(_), .. })
    );

    let content = serialized_event.deserialize().unwrap();
    assert_matches!(&content, AnyMessageLikeEventContent::_Custom { .. });
    assert_eq!(content.event_type().to_string(), "m.room.frenchie");

    let (raw, event_type) = serialized_event.raw();
    assert_eq!(event_type, "m.room.frenchie");
    assert_eq!(raw.json().to_string(), json_content);

    assert_update!((global_watch, watch) => sent { txn = txn1, event_id = event_id });

    assert!(watch.is_empty());
}

#[cfg(feature = "unstable-msc4354")]
#[async_test]
async fn test_send_sticky() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    // A typed event, sticky for five minutes.
    mock.mock_room_send()
        .body_matches_partial_json(json!({ "body": "typed" }))
        .with_sticky_duration(Duration::from_secs(300))
        .ok(event_id!("$typed"))
        .mock_once()
        .mount()
        .await;

    q.send(RoomMessageEventContent::text_plain("typed").into())
        .with_sticky_duration(Duration::from_secs(300))
        .await
        .unwrap();

    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "typed" });
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$typed") });

    // A raw event, sticky for a minute.
    mock.mock_room_send()
        .for_type("m.rtc.member".into())
        .with_sticky_duration(Duration::from_secs(60))
        .ok(event_id!("$raw"))
        .mock_once()
        .mount()
        .await;

    let raw = Raw::from_json_string(r#"{"msc4354_sticky_key": "laptop"}"#.to_owned()).unwrap();
    q.send_raw(raw, "m.rtc.member".to_owned())
        .with_sticky_duration(Duration::from_secs(60))
        .await
        .unwrap();

    assert_let!(
        Ok(Ok(RoomSendQueueUpdate::NewLocalEvent(LocalEcho { transaction_id: txn, .. }))) =
            timeout(Duration::from_secs(1), watch.recv()).await
    );
    assert_matches!(
        global_watch.recv().await,
        Ok(SendQueueUpdate { update: RoomSendQueueUpdate::NewLocalEvent(_), .. })
    );
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$raw") });

    // An event that isn't marked sticky.
    mock.mock_room_send()
        .body_matches_partial_json(json!({ "body": "regular" }))
        .without_sticky_duration()
        .ok(event_id!("$regular"))
        .mock_once()
        .mount()
        .await;

    q.send(RoomMessageEventContent::text_plain("regular").into()).await.unwrap();

    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "regular" });
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$regular") });

    assert!(watch.is_empty());
}

#[cfg(feature = "unstable-msc4354")]
#[async_test]
async fn test_editing_a_sticky_event_keeps_it_sticky() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    // Only the edited content may reach the server, and it must still be
    // sticky.
    mock.mock_room_send()
        .body_matches_partial_json(json!({ "body": "edited" }))
        .with_sticky_duration(Duration::from_secs(300))
        .ok(event_id!("$edited"))
        .mock_once()
        .mount()
        .await;

    // Hold the queue back, so that the edit applies to the local echo rather
    // than becoming an edit event of its own.
    client.send_queue().set_enabled(false).await;

    let handle = q
        .send(RoomMessageEventContent::text_plain("original").into())
        .with_sticky_duration(Duration::from_secs(300))
        .await
        .unwrap();
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "original" });

    assert!(handle.edit(RoomMessageEventContent::text_plain("edited").into()).await.unwrap());
    assert_update!((global_watch, watch) => edit { body = "edited", txn = txn });

    client.send_queue().set_enabled(true).await;

    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$edited") });
    assert!(watch.is_empty());
}

/// Changed for Dirac: a sticky event with the body "original", edited to
/// "edited" while its first attempt is on its way, which the homeserver then
/// answers with `status`. Returns once the queue has told of that failure.
#[cfg(feature = "unstable-msc4354")]
async fn sticky_event_edited_while_being_sent(
    mock: &MatrixMockServer,
    status: u16,
) -> (Client, RoomSendQueue, SendHandle) {
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    let q = room.send_queue();
    let mut errors = client.send_queue().subscribe_errors();
    mock.mock_room_state_encryption().plain().mount().await;

    // The first attempt hangs until the edit has been made.
    let lock = Arc::new(Mutex::new(()));
    let lock_guard = lock.lock().await;
    let mock_lock = lock.clone();
    let first_attempt = mock
        .mock_room_send()
        .respond_with(move |_req: &Request| {
            let lock = mock_lock.clone();
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    drop(lock.lock().await);
                });
            })
            .join()
            .unwrap();

            ResponseTemplate::new(status)
                .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "Not this time" }))
        })
        .expect(1)
        .mount_as_scoped()
        .await;

    let handle = q
        .send(RoomMessageEventContent::text_plain("original").into())
        .with_sticky_duration(Duration::from_secs(300))
        .await
        .unwrap();

    // Let the background task pick the event up and start sending it. The edit
    // is then recorded as a dependent request.
    yield_now().await;
    assert!(handle.edit(RoomMessageEventContent::text_plain("edited").into()).await.unwrap());
    assert_eq!(waiting_edits(&client).await, 1);

    drop(lock_guard);
    errors.recv().await.unwrap();
    drop(first_attempt);

    (client, q, handle)
}

/// How many edits wait for their event in the default room.
#[cfg(feature = "unstable-msc4354")]
async fn waiting_edits(client: &Client) -> usize {
    client
        .state_store()
        .load_dependent_queued_requests(*matrix_sdk_test::DEFAULT_TEST_ROOM_ID)
        .await
        .unwrap()
        .len()
}

// Changed for Dirac: an edit replaces the content of an event only where the
// homeserver refused the event: it must still be sticky then.
#[cfg(feature = "unstable-msc4354")]
#[async_test]
async fn test_editing_a_sticky_event_being_sent_keeps_it_sticky() {
    let mock = MatrixMockServer::new().await;
    let (client, q, handle) = sticky_event_edited_while_being_sent(&mock, 413).await;

    // The edit is applied to the local echo, since the event was never sent.
    timeout(Duration::from_secs(5), async {
        while waiting_edits(&client).await > 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Only the edited content reaches the homeserver on the next attempt.
    mock.mock_room_send()
        .body_matches_partial_json(json!({ "body": "edited" }))
        .with_sticky_duration(Duration::from_secs(300))
        .ok(event_id!("$edited"))
        .mock_once()
        .mount()
        .await;
    let (_, mut watch) = q.subscribe().await.unwrap();
    handle.unwedge().await.unwrap();

    assert_let_timeout!(Ok(RoomSendQueueUpdate::RetryEvent { .. }) = watch.recv());
    assert_let_timeout!(Ok(RoomSendQueueUpdate::SentEvent { event_id, .. }) = watch.recv());
    assert_eq!(event_id, event_id!("$edited"));
    assert!(q.subscribe().await.unwrap().0.is_empty());
}

// Added for Dirac: an event that may have reached the homeserver goes out again
// as the edit has it, and as sticky as it was; the edit follows as an event of
// its own, which is not sticky, for a homeserver that has the first try.
#[cfg(feature = "unstable-msc4354")]
#[async_test]
async fn test_editing_a_sticky_event_that_may_have_arrived_sends_the_edit_after_it() {
    let mock = MatrixMockServer::new().await;
    let (client, q, _handle) = sticky_event_edited_while_being_sent(&mock, 500).await;
    assert!(!q.is_enabled());

    mock.mock_room_send()
        .body_matches_partial_json(json!({ "body": "edited" }))
        .with_sticky_duration(Duration::from_secs(300))
        .ok(event_id!("$original"))
        .mock_once()
        .mount()
        .await;
    mock.mock_room_event()
        .ok(EventFactory::new()
            .text_msg("original")
            .event_id(event_id!("$original"))
            .sender(client.user_id().unwrap())
            .default_room()
            .into_event())
        .mount()
        .await;
    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "m.new_content": { "body": "edited" },
            "m.relates_to": { "rel_type": "m.replace", "event_id": "$original" },
        }))
        .without_sticky_duration()
        .ok(event_id!("$edit"))
        .mock_once()
        .mount()
        .await;

    let (_, mut watch) = q.subscribe().await.unwrap();
    q.set_enabled(true);

    assert_let_timeout!(Ok(RoomSendQueueUpdate::SentEvent { event_id, .. }) = watch.recv());
    assert_eq!(event_id, event_id!("$original"));
    assert_let_timeout!(Ok(RoomSendQueueUpdate::NewLocalEvent(_)) = watch.recv());
    assert_let_timeout!(Ok(RoomSendQueueUpdate::SentEvent { event_id, .. }) = watch.recv());
    assert_eq!(event_id, event_id!("$edit"));
    assert_eq!(waiting_edits(&client).await, 0);
}

// Changed for Dirac: a homeserver that refuses to say whether the room is
// encrypted (a 403 on its state) fails the send in a way the queue tries
// again, never as final: the message stays queued, and goes once the
// homeserver answers.
#[async_test]
async fn test_a_refused_encryption_lookup_is_tried_again() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let mut errors = client.send_queue().subscribe_errors();
    let room = mock.sync_default_joined_room(&client).await;
    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (_, mut watch) = q.subscribe().await.unwrap();

    let refused = mock
        .mock_room_state_encryption()
        .respond_with_code_and_json(
            403,
            json!({ "errcode": "M_FORBIDDEN", "error": "You may not." }),
        )
        .mount_as_scoped()
        .await;
    q.send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "1" });
    let error = assert_update!((global_watch, watch) => error { recoverable=true, txn=txn });
    assert_matches!(
        *error,
        matrix_sdk::Error::EncryptionHeld(matrix_sdk::EncryptionHold::Checking)
    );
    assert!(errors.recv().await.unwrap().is_recoverable);
    assert!(!q.is_enabled());

    drop(refused);
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$sent")).expect(1).mount().await;
    q.set_enabled(true);
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$sent") });
}

// Changed for Dirac: a send to a room whose record cannot be read (it may
// have said "encrypted") is held, never in plaintext and never for good: the
// queue tries it again by itself, and nothing is wedged.
#[async_test]
async fn test_a_send_held_for_encryption_is_never_wedged() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    let key = [b"dirac.room_encryption.".as_slice(), room.room_id().as_bytes()].concat();
    client.state_store().set_custom_value(&key, b"{\"intent\":".to_vec()).await.unwrap();
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$plain")).never().mount().await;
    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (_, mut watch) = q.subscribe().await.unwrap();

    q.send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "1" });
    let error = assert_update!((global_watch, watch) => error { recoverable=true, txn=txn });
    assert_matches!(*error, matrix_sdk::Error::EncryptionHeld(matrix_sdk::EncryptionHold::Waiting));

    let (local_echoes, _) = q.subscribe().await.unwrap();
    assert_eq!(local_echoes.len(), 1);
    assert_matches!(&local_echoes[0].content, LocalEchoContent::Event { send_error: None, .. });
}

#[async_test]
async fn test_error_then_locally_reenabling() {
    let mock = MatrixMockServer::new().await;

    let client = mock.client_builder().build().await;
    let mut errors = client.send_queue().subscribe_errors();

    // Starting with a globally enabled queue.
    assert!(client.send_queue().is_enabled());
    assert!(errors.is_empty());

    // Mark the room as joined.
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    let lock = Arc::new(Mutex::new(()));
    let lock_guard = lock.lock().await;

    let mock_lock = lock.clone();

    mock.mock_room_state_encryption().plain().mount().await;

    let scoped_send = mock
        .mock_room_send()
        .respond_with(move |_req: &Request| {
            // Wait for the signal from the main thread that we can process this
            // query.
            let mock_lock = mock_lock.clone();
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    drop(mock_lock.lock().await);
                });
            })
            .join()
            .unwrap();

            ResponseTemplate::new(500)
        })
        .expect(1) // Changed for Dirac: plaintext goes once.
        .mount_as_scoped()
        .await;

    q.send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();

    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "1" });

    {
        let (local_echoes, _) = q.subscribe().await.unwrap();
        assert_eq!(local_echoes.len(), 1);
        assert_eq!(local_echoes[0].transaction_id, txn1);
    }

    assert!(watch.is_empty());

    // No new update on the global error reporter.
    assert!(errors.is_empty());

    drop(lock_guard);

    // The exponential backoff used when retrying a request introduces a bit of
    // non-determinism, so let it fail after a large amount of time (10
    // seconds). It's the same transaction id that's used to signal the send
    // error.
    let error = assert_update!((global_watch, watch) => error { recoverable=true, txn=txn1 });
    let error = error.as_client_api_error().unwrap();
    assert_eq!(error.status_code, 500);

    sleep(Duration::from_millis(50)).await;

    assert!(watch.is_empty());

    let report = errors.recv().await.unwrap();
    assert_eq!(report.room_id, room.room_id());
    assert!(report.is_recoverable);

    // The send queue is still globally enabled,
    assert!(client.send_queue().is_enabled());
    // But the room send queue is disabled.
    assert!(!room.send_queue().is_enabled());

    drop(scoped_send);
    mock.mock_room_send().ok(event_id!("$42")).expect(1).mount().await;

    // Re-enabling the *room* queue will re-send the same message in that room.
    room.send_queue().set_enabled(true);

    assert!(errors.is_empty());

    assert!(client.send_queue().is_enabled());
    assert!(room.send_queue().is_enabled());

    assert_update!((global_watch, watch) => sent { txn=txn1, event_id=event_id!("$42") });

    assert!(errors.is_empty());
    assert!(watch.is_empty());
}

#[async_test]
async fn test_error_then_globally_reenabling() {
    let mock = MatrixMockServer::new().await;

    let client = mock.client_builder().build().await;
    let mut errors = client.send_queue().subscribe_errors();

    // Starting with a globally enabled queue.
    assert!(client.send_queue().is_enabled());
    assert!(errors.is_empty());

    // Mark the room as joined.
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.verify_and_reset().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().error500().expect(1).mount().await;

    q.send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();

    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "1" });

    assert!(watch.is_empty());

    // We receive an error.
    let report = errors.recv().await.unwrap();
    assert_eq!(report.room_id, room.room_id());
    assert!(report.is_recoverable);

    // The exponential backoff used when retrying a request introduces a bit of
    // non-determinism, so let it fail after a large amount of time (10
    // seconds). It's the same transaction id that's used to signal the send
    // error.
    assert_update!((global_watch, watch) => error { txn=txn1 });

    // The send queue is still globally enabled,
    assert!(client.send_queue().is_enabled());
    // But the room send queue is disabled.
    assert!(!room.send_queue().is_enabled());

    assert!(watch.is_empty());

    mock.verify_and_reset().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$42")).expect(1).mount().await;

    // Re-enabling the global queue will cause the event to be sent.
    client.send_queue().set_enabled(true).await;

    assert!(client.send_queue().is_enabled());
    assert!(room.send_queue().is_enabled());

    assert_update!((global_watch, watch) => sent { txn=txn1, event_id=event_id!("$42") });

    assert!(errors.is_empty());
    assert!(watch.is_empty());
}

#[async_test]
async fn test_reenabling_queue() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let errors = client.send_queue().subscribe_errors();

    assert!(errors.is_empty());

    // When I start with a disabled send queue,
    client.send_queue().set_enabled(false).await;

    assert!(!client.send_queue().is_enabled());
    assert!(!room.send_queue().is_enabled());
    assert!(errors.is_empty());

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    // Three messages are queued.
    q.send(RoomMessageEventContent::text_plain("msg1").into()).await.unwrap();
    q.send(RoomMessageEventContent::text_plain("msg2").into()).await.unwrap();
    q.send(RoomMessageEventContent::text_plain("msg3").into()).await.unwrap();

    for i in 1..=3 {
        assert_update!((global_watch, watch) => local echo { body = format!("msg{i}") });
    }

    {
        let (local_echoes, _) = q.subscribe().await.unwrap();
        assert_eq!(local_echoes.len(), 3);
    }

    assert!(watch.is_empty());

    // Messages aren't sent immediately.
    sleep(Duration::from_millis(500)).await;

    assert!(watch.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$2")).mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$3")).mock_once().mount().await;

    // But when reenabling the queue globally,
    client.send_queue().set_enabled(true).await;

    assert!(client.send_queue().is_enabled());
    assert!(room.send_queue().is_enabled());
    assert!(errors.is_empty());

    // They're sent, in the same order.
    for i in 1..=3 {
        let event_id = OwnedEventId::try_from(format!("${i}").as_str()).unwrap();
        assert_update!((global_watch, watch) => sent { event_id = event_id });
    }

    assert!(errors.is_empty());
    assert!(watch.is_empty());
}

#[async_test]
async fn test_disjoint_enabled_status() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id1 = TestRoom::Default;
    let room_id2 = TestRoom::Other;

    let client = mock.client_builder().build().await;
    let room1 = mock.sync_joined_room(&client, room_id1).await;
    let room2 = mock.sync_joined_room(&client, room_id2).await;

    // When I start with a disabled send queue,
    client.send_queue().set_enabled(false).await;

    // All queues are marked as disabled.
    assert!(!client.send_queue().is_enabled());
    assert!(!room1.send_queue().is_enabled());
    assert!(!room2.send_queue().is_enabled());

    // When I enable globally,
    client.send_queue().set_enabled(true).await;

    // This enables globally and locally.
    assert!(client.send_queue().is_enabled());
    assert!(room1.send_queue().is_enabled());
    assert!(room2.send_queue().is_enabled());

    // I can disable one locally,
    room1.send_queue().set_enabled(false);

    // And it doesn't touch the state of other rooms.
    assert!(client.send_queue().is_enabled());
    assert!(!room1.send_queue().is_enabled());
    assert!(room2.send_queue().is_enabled());
}

#[async_test]
async fn test_cancellation() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    let lock = Arc::new(Mutex::new(()));
    let lock_guard = lock.lock().await;

    let mock_lock = lock.clone();

    mock.mock_room_state_encryption().plain().mount().await;

    let num_request = std::sync::Mutex::new(1);
    mock.mock_room_send()
        .respond_with(move |_req: &Request| {
            // Wait for the signal from the main thread that we can process this
            // query.
            let mock_lock = mock_lock.clone();
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    drop(mock_lock.lock().await);
                });
            })
            .join()
            .unwrap();

            let mut num_request = num_request.lock().unwrap();

            let event_id = format!("${}", *num_request);
            *num_request += 1;

            ResponseTemplate::new(200).set_body_json(json!({
                "event_id": event_id,
            }))
        })
        .expect(2)
        .mount()
        .await;

    // The redact of txn1 will happen because we asked for it previously.
    mock.mock_room_redact().ok(event_id!("$1")).mount().await;

    let handle1 = q.send(RoomMessageEventContent::text_plain("msg1").into()).await.unwrap();
    let handle2 = q.send(RoomMessageEventContent::text_plain("msg2").into()).await.unwrap();
    q.send(RoomMessageEventContent::text_plain("msg3").into()).await.unwrap();
    q.send(RoomMessageEventContent::text_plain("msg4").into()).await.unwrap();
    q.send(RoomMessageEventContent::text_plain("msg5").into()).await.unwrap();

    // Receiving updates for local echoes.
    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "msg1" });
    let (txn2, _) = assert_update!((global_watch, watch) => local echo { body = "msg2" });
    let (txn3, handle3) = assert_update!((global_watch, watch) => local echo { body = "msg3" });
    let (txn4, _) = assert_update!((global_watch, watch) => local echo { body = "msg4" });
    let (txn5, _) = assert_update!((global_watch, watch) => local echo { body = "msg5" });
    assert!(watch.is_empty());

    // Let the background task start now.
    yield_now().await;

    // While the first item is being sent, the system records the intent to
    // abort it.
    assert!(handle1.abort().await.unwrap());
    assert_update!((global_watch, watch) => cancelled { txn = txn1 });
    assert!(watch.is_empty());

    // The second item is pending, so we can abort it, using the handle returned
    // by `send()`.
    assert!(handle2.abort().await.unwrap());
    assert_update!((global_watch, watch) => cancelled { txn = txn2 });
    assert!(watch.is_empty());

    // The third item is pending, so we can abort it, using the handle received
    // from the update.
    assert!(handle3.abort().await.unwrap());
    assert_update!((global_watch, watch) => cancelled { txn = txn3 });
    assert!(watch.is_empty());

    // The fourth item is pending, so we can abort it, using an handle provided
    // by the initial array of values.
    let (mut local_echoes, _) = q.subscribe().await.unwrap();

    // Changed for Dirac: at this point, local echoes = txn4, txn5. The first one
    // was taken back, and is not shown while its redaction waits.
    assert_eq!(local_echoes.len(), 2);

    let local_echo4 = local_echoes.remove(0);
    assert_eq!(local_echo4.transaction_id, txn4, "local echoes: {local_echoes:?}");

    let LocalEchoContent::Event { send_handle: handle4, .. } = local_echo4.content else {
        panic!("unexpected local echo content");
    };
    assert!(handle4.abort().await.unwrap());
    assert_update!((global_watch, watch) => cancelled { txn = txn4 });
    assert!(watch.is_empty());

    // Let the server process the responses.
    drop(lock_guard);

    // Now the server will process msg1 and msg5.
    assert_update!((global_watch, watch) => sent { txn = txn1, });
    assert_update!((global_watch, watch) => sent { txn = txn5, });
    assert!(watch.is_empty());
}

#[async_test]
async fn test_edit() {
    // Simplified version of test_cancellation: we don't test for
    // _every single way_ to edit a local echo, since if the cancellation test
    // passes, all ways would work here too similarly.

    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    let lock = Arc::new(Mutex::new(()));
    let lock_guard = lock.lock().await;

    let mock_lock = lock.clone();

    mock.mock_room_state_encryption().plain().mount().await;

    let num_request = std::sync::Mutex::new(1);
    mock.mock_room_send()
        .respond_with(move |_req: &Request| {
            // Wait for the signal from the main thread that we can process this
            // query.
            let mock_lock = mock_lock.clone();
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    drop(mock_lock.lock().await);
                });
            })
            .join()
            .unwrap();

            let mut num_request = num_request.lock().unwrap();

            let event_id = format!("${}", *num_request);
            *num_request += 1;

            ResponseTemplate::new(200).set_body_json(json!({
                "event_id": event_id,
            }))
        })
        .expect(3)
        .mount()
        .await;

    // The /event endpoint is used to retrieve the original event, during
    // creation of the edit event.
    mock.mock_room_event()
        .room(TestRoom::Default)
        .ok(EventFactory::new()
            .text_msg("msg1")
            .event_id(event_id!("$1"))
            .sender(client.user_id().unwrap())
            .default_room()
            .into_event())
        .expect(1)
        .named("room_event")
        .mount()
        .await;

    let handle1 = q.send(RoomMessageEventContent::text_plain("msg1").into()).await.unwrap();
    let handle2 = q.send(RoomMessageEventContent::text_plain("msg2").into()).await.unwrap();

    // Receiving updates for local echoes.
    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "msg1" });
    let (txn2, _) = assert_update!((global_watch, watch) => local echo { body = "msg2" });
    assert!(watch.is_empty());

    // Let the background task start now.
    yield_now().await;

    // While the first item is being sent, the system remembers the intent to
    // edit it, and will send it later.
    assert!(
        handle1
            .edit(RoomMessageEventContent::text_plain("it's never too late!").into())
            .await
            .unwrap()
    );
    assert_update!((global_watch, watch) => edit { body = "it's never too late!", txn = txn1 });

    // The second item is pending, so we can edit it, using the handle returned
    // by `send()`.
    assert!(
        handle2
            .edit(RoomMessageEventContent::text_plain("new content, who diz").into())
            .await
            .unwrap()
    );
    assert_update!((global_watch, watch) => edit { body = "new content, who diz", txn = txn2 });
    assert!(watch.is_empty());

    // Let the server process the responses.
    drop(lock_guard);

    // The queue sends the first event, without the edit.
    assert_update!((global_watch, watch) => sent { txn = txn1, });

    // Changed for Dirac: the edit is announced as a local echo first.
    assert_update!((global_watch, watch) => promoted edit);

    // The queue sends the edit; we can't check the transaction id because it's
    // unknown.
    assert_update!((global_watch, watch) => sent {});

    // The queue sends the second event.
    assert_update!((global_watch, watch) => sent { txn = txn2, });

    assert!(watch.is_empty());
}

#[async_test]
async fn test_edit_keeps_extra_content() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    let sent_body = Arc::new(std::sync::Mutex::new(None));
    let sent_body_clone = sent_body.clone();
    mock.mock_room_send()
        .respond_with(move |req: &Request| {
            *sent_body_clone.lock().unwrap() =
                Some(serde_json::from_slice::<serde_json::Value>(&req.body).unwrap());
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$1" }))
        })
        .mock_once()
        .mount()
        .await;

    // Queue an event with extra content, without sending it yet.
    q.set_enabled(false);

    let handle = q
        .send(RoomMessageEventContent::text_plain("hello").into())
        .with_extra_content(serde_json::Map::from_iter([(
            "com.example.key".to_owned(),
            json!("kept"),
        )]))
        .await
        .unwrap();

    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "hello" });

    // Edit it: only its content is replaced.
    assert!(handle.edit(RoomMessageEventContent::text_plain("edited").into()).await.unwrap());

    let edited = assert_update!((global_watch, watch) => edit local echo { txn = txn });
    assert_eq!(edited.body(), "edited");

    q.set_enabled(true);
    assert_update!((global_watch, watch) => sent { txn = txn, });

    // The extra content the event was queued with is sent along the edit.
    let sent_body = sent_body.lock().unwrap().take().unwrap();
    assert_eq!(sent_body["body"], "edited");
    assert_eq!(sent_body["com.example.key"], "kept");

    assert!(watch.is_empty());
}

/// Changed for Dirac: a raw content is all of what the event is to say. What
/// it leaves out of the extra content the event was queued with is gone, also
/// where the event is being sent and the edit waits for it.
#[async_test]
async fn test_a_raw_edit_replaces_the_extra_content_too() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send()
        .with_delay(Duration::from_secs(1))
        .ok(event_id!("$1"))
        .mock_once()
        .mount()
        .await;

    let q = room.send_queue();
    let (_, mut watch) = q.subscribe().await.unwrap();
    q.set_enabled(false);
    let handle = q
        .send(RoomMessageEventContent::text_plain("a secret").into())
        .with_extra_content(serde_json::Map::from_iter([
            ("format".to_owned(), json!("org.matrix.custom.html")),
            ("formatted_body".to_owned(), json!("<b>a secret</b>")),
        ]))
        .await
        .unwrap();
    assert_let_timeout!(Ok(RoomSendQueueUpdate::NewLocalEvent(_)) = watch.recv());

    let edited = |body: &str| {
        let content = json!({ "msgtype": "m.text", "body": body, "com.example.key": body });
        Raw::new(&content).unwrap().cast_unchecked()
    };
    for body in ["taken back", "said again"] {
        assert!(handle.edit_raw(edited(body), "m.room.message".to_owned()).await.unwrap());
        assert_let_timeout!(
            Ok(RoomSendQueueUpdate::ReplacedLocalEvent { new_content, .. }) = watch.recv()
        );
        let shown: serde_json::Value = new_content.raw().0.deserialize_as().unwrap();
        assert_eq!(shown, json!({ "msgtype": "m.text", "body": body, "com.example.key": body }));

        // The second time, the event is being sent.
        q.set_enabled(true);
        sleep(Duration::from_millis(250)).await;
    }

    let waiting = client.state_store().load_dependent_queued_requests(room.room_id()).await;
    let waiting = waiting.unwrap();
    assert_let!(
        [
            DependentQueuedRequest {
                kind: DependentQueuedRequestKind::EditEvent { extra_content: None, .. },
                ..
            }
        ] = waiting.as_slice()
    );
    let requests = mock.server().received_requests().await.unwrap();
    let sent = requests.iter().find(|request| request.url.path().contains("/send/")).unwrap();
    let sent: serde_json::Value = sent.body_json().unwrap();
    assert_eq!(sent["body"], "taken back");
    assert_eq!(sent.get("formatted_body"), None);
}

#[async_test]
async fn test_edit_with_poll_start() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    let lock = Arc::new(Mutex::new(()));
    let lock_guard = lock.lock().await;

    let mock_lock = lock.clone();

    mock.mock_room_state_encryption().plain().mount().await;

    let num_request = std::sync::Mutex::new(1);
    mock.mock_room_send()
        .respond_with(move |_req: &Request| {
            // Wait for the signal from the main thread that we can process this
            // query.
            let mock_lock = mock_lock.clone();
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    drop(mock_lock.lock().await);
                });
            })
            .join()
            .unwrap();

            let mut num_request = num_request.lock().unwrap();

            let event_id = format!("${}", *num_request);
            *num_request += 1;

            ResponseTemplate::new(200).set_body_json(json!({
                "event_id": event_id,
            }))
        })
        .named("send_event")
        .expect(2)
        .mount()
        .await;

    // The /event endpoint is used to retrieve the original event, during
    // creation of the edit event.
    mock.mock_room_event()
        .ok(EventFactory::new()
            .poll_start("poll_start", "question", vec!["Answer A"])
            .event_id(event_id!("$1"))
            .sender(client.user_id().unwrap())
            .default_room()
            .into_event())
        .expect(1)
        .named("get_event")
        .mount()
        .await;

    let poll_answers: UnstablePollAnswers =
        vec![UnstablePollAnswer::new("A", "Answer A")].try_into().unwrap();
    let poll_start_block = UnstablePollStartContentBlock::new("question", poll_answers);
    let poll_start_content = UnstablePollStartEventContent::New(
        NewUnstablePollStartEventContent::plain_text("poll_start", poll_start_block),
    );
    let handle = q.send(poll_start_content.into()).await.unwrap();

    // Receiving updates for local echoes.
    assert_let!(
        Ok(Ok(RoomSendQueueUpdate::NewLocalEvent(LocalEcho {
            content: LocalEchoContent::Event {
                serialized_event,
                // New local echoes should always start as not wedged.
                send_error: None,
                ..
            },
            transaction_id: txn1,
        }))) = timeout(Duration::from_secs(1), watch.recv()).await
    );
    assert_matches!(
        global_watch.recv().await,
        Ok(SendQueueUpdate { update: RoomSendQueueUpdate::NewLocalEvent(_), .. })
    );

    let content = serialized_event.deserialize().unwrap();
    assert_let!(AnyMessageLikeEventContent::UnstablePollStart(_) = content);
    assert!(watch.is_empty());

    // Let the background task start now.
    yield_now().await;

    // Edit the poll start event
    let poll_answers: UnstablePollAnswers =
        vec![UnstablePollAnswer::new("B", "Answer B")].try_into().unwrap();
    let poll_start_block = UnstablePollStartContentBlock::new("edited question", poll_answers);
    let poll_start_content = UnstablePollStartEventContent::New(
        NewUnstablePollStartEventContent::plain_text("poll_start (edited)", poll_start_block),
    );
    assert!(handle.edit(poll_start_content.into()).await.unwrap());

    assert_let!(
        Ok(Ok(RoomSendQueueUpdate::ReplacedLocalEvent {
            transaction_id: new_txn1,
            new_content: serialized_event,
        })) = timeout(Duration::from_secs(1), watch.recv()).await
    );
    assert_matches!(
        global_watch.recv().await,
        Ok(SendQueueUpdate { update: RoomSendQueueUpdate::ReplacedLocalEvent { .. }, .. })
    );
    let content = serialized_event.deserialize().unwrap();
    assert_let!(
        AnyMessageLikeEventContent::UnstablePollStart(UnstablePollStartEventContent::New(
            poll_start
        )) = content
    );
    assert_eq!(poll_start.text.unwrap(), "poll_start (edited)");
    assert_eq!(txn1, new_txn1);
    assert!(watch.is_empty());

    // Let the server process the responses.
    drop(lock_guard);

    // Now the server will process the events in order.
    assert_update!((global_watch, watch) => sent { txn = txn1, });

    // Changed for Dirac: the edit is announced as a local echo first.
    assert_update!((global_watch, watch) => promoted edit);

    // Let a bit of time to process the edit event sent to the server for txn1.
    assert_update!((global_watch, watch) => sent {});

    assert!(watch.is_empty());
}

#[async_test]
async fn test_edit_while_being_sent_and_fails() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    let lock = Arc::new(Mutex::new(()));
    let lock_guard = lock.lock().await;

    let mock_lock = lock.clone();

    mock.mock_room_state_encryption().plain().mount().await;

    mock.mock_room_send()
        .respond_with(move |_req: &Request| {
            // Wait for the signal from the main thread that we can process this
            // query.
            let mock_lock = mock_lock.clone();
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    drop(mock_lock.lock().await);
                });
            })
            .join()
            .unwrap();

            ResponseTemplate::new(500)
        })
        // Changed for Dirac: once; a message in plaintext is never sent
        // again by the transport (see `room::futures::plain_dispatch`).
        .expect(1)
        .mount()
        .await;

    let handle = q.send(RoomMessageEventContent::text_plain("yo").into()).await.unwrap();

    // Receiving updates for local echoes.
    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "yo" });
    assert!(watch.is_empty());

    // Let the background task start now.
    yield_now().await;

    // While the first item is being sent, the system remembers the intent to
    // edit it, and will send it later.
    assert!(
        handle
            .edit(RoomMessageEventContent::text_plain("it's never too late!").into())
            .await
            .unwrap()
    );
    assert_update!((global_watch, watch) => edit { body = "it's never too late!", txn = txn1 });

    // Let the server process the responses.
    drop(lock_guard);

    // Now the server will process the messages in order.
    assert_update!((global_watch, watch) => error { recoverable = true, txn = txn1 });

    assert!(watch.is_empty());

    // Looking back at the local echoes will indicate a local echo for
    // `it's never too late`.
    let (local_echoes, _) = q.subscribe().await.unwrap();
    assert_eq!(local_echoes.len(), 1);
    assert_eq!(local_echoes[0].transaction_id, txn1);

    let LocalEchoContent::Event { serialized_event, .. } = &local_echoes[0].content else {
        panic!("unexpected local echo content")
    };
    let event = serialized_event.deserialize().unwrap();

    assert_let!(AnyMessageLikeEventContent::RoomMessage(msg) = event);
    assert_eq!(msg.body(), "it's never too late!");
}

#[async_test]
async fn test_edit_wakes_the_sending_task() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    let send_mock_scope = mock.mock_room_send().error_too_large().expect(1).mount_as_scoped().await;

    let handle =
        q.send(RoomMessageEventContent::text_plain("welcome to my ted talk").into()).await.unwrap();

    // Receiving an update for the local echo.
    let (txn, _) =
        assert_update!((global_watch, watch) => local echo { body = "welcome to my ted talk" });
    assert!(watch.is_empty());

    // Let the background task start now.
    yield_now().await;

    assert_update!((global_watch, watch) => error { recoverable = false, txn = txn });
    assert!(watch.is_empty());

    // Now edit the event's content (imagine we make it "shorter").
    drop(send_mock_scope);

    // And re-enable the send queue (it was disabled since the edit caused a
    // permanent error).
    q.set_enabled(true);

    mock.mock_room_send().ok(event_id!("$1")).mount().await;

    let edited = handle
        .edit(RoomMessageEventContent::text_plain("here's the summary of my ted talk").into())
        .await
        .unwrap();
    assert!(edited);

    // Let the server process the message.
    assert_update!((global_watch, watch) => edit { body = "here's the summary of my ted talk", txn = txn });
    assert_update!((global_watch, watch) => sent { txn = txn, });

    assert!(watch.is_empty());
}

#[async_test]
async fn test_abort_after_disable() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let mut errors = client.send_queue().subscribe_errors();

    assert!(errors.is_empty());

    // Start with an enabled sending queue.
    client.send_queue().set_enabled(true).await;

    assert!(client.send_queue().is_enabled());

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.verify_and_reset().await;

    mock.mock_room_state_encryption().plain().mount().await;

    // Respond to /send with a transient 500 error. Changed for Dirac: a
    // message in plaintext goes once; the queue decides again before it
    // tries again.
    mock.mock_room_send().error500().expect(1).mount().await;

    // One message is queued.
    let handle = q.send(RoomMessageEventContent::text_plain("hey there").into()).await.unwrap();

    // It is first seen as a local echo,
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "hey there" });

    // Waiting for the global status to report the queue is getting disabled.
    let report = errors.recv().await.unwrap();
    assert_eq!(report.room_id, room.room_id());

    // The room updates will report the error, then the cancelled event,
    // eventually.
    assert_update!((global_watch, watch) => error { recoverable=true, });

    // The room queue has been disabled, but not the client wide one.
    assert!(!room.send_queue().is_enabled());
    assert!(client.send_queue().is_enabled());

    // Aborting the sending should work.
    assert!(handle.abort().await.unwrap());

    assert_update!((global_watch, watch) => cancelled { txn = txn });

    assert!(watch.is_empty());
    assert!(errors.is_empty());
}

#[async_test]
async fn test_abort_or_edit_after_send() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    // Start with an enabled sending queue.
    client.send_queue().set_enabled(true).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.verify_and_reset().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$1")).mount().await;

    let handle = q.send(RoomMessageEventContent::text_plain("hey there").into()).await.unwrap();

    // It is first seen as a local echo,
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "hey there" });
    // Then sent.
    assert_update!((global_watch, watch) => sent { txn = txn, });

    // Editing shouldn't work anymore.
    assert!(
        handle
            .edit(
                RoomMessageEventContent::text_plain("i meant something completely different")
                    .into()
            )
            .await
            .unwrap()
            .not()
    );
    // Neither will aborting.
    assert!(handle.abort().await.unwrap().not());
    // Or sending a reaction.
    assert!(handle.react("😊".to_owned()).await.unwrap().is_none());

    assert!(watch.is_empty());
}

#[async_test]
async fn test_abort_while_being_sent_and_fails() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    let lock = Arc::new(Mutex::new(()));
    let lock_guard = lock.lock().await;

    let mock_lock = lock.clone();

    mock.mock_room_state_encryption().plain().mount().await;

    mock.mock_room_send()
        .respond_with(move |_req: &Request| {
            // Wait for the signal from the main thread that we can process this
            // query.
            let mock_lock = mock_lock.clone();
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    drop(mock_lock.lock().await);
                });
            })
            .join()
            .unwrap();

            ResponseTemplate::new(500)
        })
        .expect(1) // Changed for Dirac: plaintext goes once.
        .mount()
        .await;

    let handle = q.send(RoomMessageEventContent::text_plain("yo").into()).await.unwrap();

    // Receiving updates for local echoes.
    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "yo" });
    assert!(watch.is_empty());

    // Let the background task start now.
    yield_now().await;

    // While the item is being sent, the system remembers the intent to redact
    // it later.
    assert!(handle.abort().await.unwrap());
    assert_update!((global_watch, watch) => cancelled { txn = txn1 });

    // Let the server process the responses.
    drop(lock_guard);

    // Now the server will process the messages in order.
    assert_update!((global_watch, watch) => error { recoverable = true, txn = txn1 });

    assert!(watch.is_empty());

    // Looking back at the local echoes will indicate a local echo for
    // `it's never too late`.
    let (local_echoes, _) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
}

#[async_test]
async fn test_abort_with_reason_while_being_sent_then_sent() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    // Sending will take a moment, so the abort happens while the event is being
    // sent.
    mock.mock_room_send()
        .with_delay(Duration::from_secs(1))
        .ok(event_id!("$1"))
        .mock_once()
        .mount()
        .await;

    // The send wins the race, so the abort materializes as a server-side
    // redaction.
    mock.mock_room_redact().ok(event_id!("$redaction")).mock_once().mount().await;

    let handle = q.send(RoomMessageEventContent::text_plain("hey there").into()).await.unwrap();
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "hey there" });

    // Let the background task pick the request up.
    sleep(Duration::from_millis(250)).await;

    // While the item is being sent, the system remembers the intent to redact
    // it later, along with the reason.
    assert!(handle.abort_with_reason(Some("changed my mind".to_owned())).await.unwrap());
    assert_update!((global_watch, watch) => cancelled { txn = txn });

    // The event is still sent, then redacted.
    assert_update!((global_watch, watch) => sent { txn = txn, });

    // Let the redaction endpoint be called.
    sleep(Duration::from_secs(1)).await;

    // The redaction carried the reason.
    let requests = mock.server().received_requests().await.unwrap();
    let redaction = requests
        .iter()
        .find(|req| req.url.path().contains("/redact/"))
        .expect("a redaction request must have been received");
    let body: serde_json::Value = redaction.body_json().unwrap();
    assert_eq!(body["reason"], "changed my mind");

    assert!(watch.is_empty());
}

// Changed for Dirac: an edit that leaves an event being sent alone changes
// nothing: the event goes out as it was, and no edit follows it.
#[async_test]
async fn test_edit_in_place_leaves_an_event_being_sent_alone() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    // Sending will take a moment, so the edit happens while the event is being
    // sent. It is the only event sent.
    mock.mock_room_send()
        .with_delay(Duration::from_secs(1))
        .ok(event_id!("$1"))
        .mock_once()
        .mount()
        .await;

    let handle = q.send(RoomMessageEventContent::text_plain("hey there").into()).await.unwrap();
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "hey there" });

    // Let the background task pick the request up.
    sleep(Duration::from_millis(250)).await;

    let edited = handle
        .edit_raw_in_place(
            Raw::new(&RoomMessageEventContent::text_plain("hey here")).unwrap().cast_unchecked(),
            "m.room.message".to_owned(),
        )
        .await
        .unwrap();
    assert!(!edited, "an event being sent is left alone");

    // The event is sent as it was.
    assert_update!((global_watch, watch) => sent { txn = txn, });

    // No edit follows it.
    sleep(Duration::from_secs(1)).await;
    let requests = mock.server().received_requests().await.unwrap();
    let sent: Vec<_> =
        requests.iter().filter(|request| request.url.path().contains("/send/")).collect();
    assert_eq!(sent.len(), 1, "only the event itself was sent");
    let body: serde_json::Value = sent[0].body_json().unwrap();
    assert_eq!(body["body"], "hey there");
    assert!(watch.is_empty());
}

#[async_test]
async fn test_unrecoverable_errors() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let mut errors = client.send_queue().subscribe_errors();

    assert!(errors.is_empty());

    // Start with an enabled sending queue.
    client.send_queue().set_enabled(true).await;

    assert!(client.send_queue().is_enabled());

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.verify_and_reset().await;

    mock.mock_room_state_encryption().plain().mount().await;

    // Respond to the first /send with an unrecoverable error. The success mock
    // for the second message is only mounted after the wedged message gets
    // cancelled, so a request sneaking past the wedge fails loudly regardless
    // of timing.
    mock.mock_room_send().error_too_large().mock_once().mount().await;

    // Queue two messages.
    let handle1 =
        q.send(RoomMessageEventContent::text_plain("i'm too big for ya").into()).await.unwrap();
    q.send(RoomMessageEventContent::text_plain("aloha").into()).await.unwrap();

    // First message is seen as a local echo.
    let (txn1, _) =
        assert_update!((global_watch, watch) => local echo { body = "i'm too big for ya" });

    // Second message is seen as a local echo.
    let (txn2, _) = assert_update!((global_watch, watch) => local echo { body = "aloha" });

    // There will be an error report for the first message, indicating that the
    // error is unrecoverable.
    let report = errors.recv().await.unwrap();
    assert_eq!(report.room_id, room.room_id());
    assert!(!report.is_recoverable);

    // The room updates will report the error for the first message as
    // unrecoverable too.
    assert_update!((global_watch, watch) => error { recoverable=false, txn=txn1 });

    // The queue stays enabled: the wedged request alone blocks it, which
    // preserves ordering without stopping the room from ever sending again.
    assert!(room.send_queue().is_enabled());

    // The second message is NOT sent: the wedged first message blocks the
    // queue, so messages aren't sent out of order. Its success mock is only
    // mounted below, so a request sneaking past the wedge fails loudly.
    //
    // Cancelling the wedged message unblocks the queue.
    mock.mock_room_send().ok(event_id!("$42")).mock_once().mount().await;
    assert!(handle1.abort().await.unwrap());
    assert_update!((global_watch, watch) => cancelled { txn = txn1 });

    // The second message will be properly sent.
    assert_update!((global_watch, watch) => sent { txn=txn2, event_id=event_id!("$42") });

    assert!(room.send_queue().is_enabled());
    assert!(client.send_queue().is_enabled());
}

#[async_test]
async fn test_unwedge_unrecoverable_errors() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let mut errors = client.send_queue().subscribe_errors();

    assert!(errors.is_empty());

    // Start with an enabled sending queue.
    client.send_queue().set_enabled(true).await;

    assert!(client.send_queue().is_enabled());

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.verify_and_reset().await;

    mock.mock_room_state_encryption().plain().mount().await;

    // Respond to the first /send with an unrecoverable error.
    mock.mock_room_send().error_too_large().mock_once().mount().await;
    // Respond to the second /send with an OK response.
    mock.mock_room_send().ok(event_id!("$42")).mock_once().mount().await;

    // Queue the unrecoverable message.
    let send_handle =
        q.send(RoomMessageEventContent::text_plain("i'm too big for ya").into()).await.unwrap();

    // Message is seen as a local echo.
    let (txn1, _) =
        assert_update!((global_watch, watch) => local echo { body = "i'm too big for ya" });

    // There will be an error report for the first message, indicating that the
    // error is unrecoverable.
    let report = errors.recv().await.unwrap();
    assert_eq!(report.room_id, room.room_id());
    assert!(!report.is_recoverable);

    // The room updates will report the error for the first message as
    // unrecoverable too.
    assert_update!((global_watch, watch) => error { recoverable=false, txn=txn1 });

    // The queue stays enabled; only the wedged request blocks it.
    assert!(room.send_queue().is_enabled());
    assert!(client.send_queue().is_enabled());
    assert!(watch.is_empty());

    // Unwedge the previously failed message and try sending it again
    send_handle.unwedge().await.unwrap();

    // The message should be retried
    assert_update!((global_watch, watch) => retry { txn=txn1 });

    // Then eventually sent and a remote echo received
    assert_update!((global_watch, watch) => sent { txn=txn1, event_id=event_id!("$42") });
}

// Added for Dirac: a request parked for want of a valid login waits for the
// next one, and the clean-up after a refusal leaves it.
#[async_test]
async fn test_abort_if_wedged_leaves_what_waits_for_a_sign_in() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id!("!a:b.c")).await;
    let mut errors = client.send_queue().subscribe_errors();
    let q = room.send_queue();
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().error_unknown_token(false).mount().await;

    let handle = q.send(RoomMessageEventContent::text_plain("later").into()).await.unwrap();
    assert!(!errors.recv().await.unwrap().is_recoverable);
    assert!(!handle.abort_if_wedged().await.unwrap());
    assert_eq!(q.subscribe().await.unwrap().0.len(), 1);
}

// Added for Dirac: what is given up as too old is taken out while it is
// queued, not if it waits for a new sign-in by then.
#[async_test]
async fn test_abort_if_wedged_or_queued_leaves_what_waits_for_a_sign_in() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id!("!a:b.c")).await;
    let mut errors = client.send_queue().subscribe_errors();
    let q = room.send_queue();
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_redact()
        .respond_with_code_and_json(
            401,
            json!({ "errcode": "M_UNKNOWN_TOKEN", "error": "Unrecognized access token" }),
        )
        .mount()
        .await;

    q.set_enabled(false);
    let kept = q.redact(owned_event_id!("$1"), None).await.unwrap();
    let old = q.redact(owned_event_id!("$2"), None).await.unwrap();
    assert!(old.abort_if_wedged_or_queued().await.unwrap());
    q.set_enabled(true);
    assert!(!errors.recv().await.unwrap().is_recoverable);
    assert!(!kept.abort_if_wedged_or_queued().await.unwrap());
    assert_eq!(q.subscribe().await.unwrap().0.len(), 1);
}

// Added for Dirac: a message and a file given up before the queue starts stay
// in it, failed for their age, also what waited for a new sign-in; each
// goes only once it is retried.
#[async_test]
async fn test_give_up_keeps_what_was_queued_until_it_is_retried() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id!("!a:b.c")).await;
    let mut errors = client.send_queue().subscribe_errors();
    let q = room.send_queue();
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    let signed_out = mock.mock_room_send().error_unknown_token(false).mount_as_scoped().await;
    let text = q.send(RoomMessageEventContent::text_plain("old").into()).await.unwrap();
    assert!(!errors.recv().await.unwrap().is_recoverable);
    drop(signed_out);
    q.set_enabled(false);
    let file = q
        .send_attachment("old.txt", mime::TEXT_PLAIN, b"old".to_vec(), AttachmentConfig::new())
        .await
        .unwrap();

    for handle in [&text, &file] {
        assert!(handle.give_up().await.unwrap());
    }
    let (echoes, _) = q.subscribe().await.unwrap();
    assert_eq!(echoes.len(), 2);
    for echo in &echoes {
        assert_let!(LocalEchoContent::Event { send_error: Some(error), .. } = &echo.content);
        assert_matches!(error, QueueWedgeError::GenericApiError { msg } if msg == GIVEN_UP);
    }

    mock.mock_upload().ok(mxc_uri!("mxc://b.c/old")).expect(1).mount().await;
    mock.mock_room_send().ok(event_id!("$old")).expect(2).mount().await;
    q.set_enabled(true);
    sleep(Duration::from_millis(500)).await;
    let sent = async || {
        let requests = mock.server().received_requests().await.unwrap();
        let to = |part: &str| requests.iter().filter(|r| r.url.path().contains(part)).count();
        (to("/send/m.room.message"), to("/media/v3/upload"))
    };
    assert_eq!(sent().await, (1, 0), "only the one refused for its token");
    for handle in [&text, &file] {
        handle.unwedge().await.unwrap();
    }
    timeout(Duration::from_secs(5), async {
        while !q.subscribe().await.unwrap().0.is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(sent().await, (3, 1));
}

// Added for Dirac: `abort_if_wedged` takes out a request parked after a
// failure for good, and leaves one that is tried again since.
#[async_test]
async fn test_abort_if_wedged_leaves_what_is_tried_again() {
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;
    client.send_queue().set_enabled(true).await;
    let mut errors = client.send_queue().subscribe_errors();
    let q = room.send_queue();
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().error_too_large().mount().await;

    let handle = q.send(RoomMessageEventContent::text_plain("refused").into()).await.unwrap();
    assert!(!errors.recv().await.unwrap().is_recoverable);

    // Tried again before the clean-up gets to it: it stays.
    q.set_enabled(false);
    handle.unwedge().await.unwrap();
    assert!(!handle.abort_if_wedged().await.unwrap());
    assert_eq!(q.subscribe().await.unwrap().0.len(), 1);

    // Refused again, it goes, once.
    q.set_enabled(true);
    assert!(!errors.recv().await.unwrap().is_recoverable);
    assert!(handle.abort_if_wedged().await.unwrap());
    assert!(!handle.abort_if_wedged().await.unwrap());
    assert!(q.subscribe().await.unwrap().0.is_empty());
}

// Changed for Dirac: a message in plaintext rejected for its access token is
// not sent again by the token refresh that follows, but the refresh's success
// makes it a recoverable failure: the queue decides again (asking whether the
// room is encrypted) and sends it, never wedged.
#[async_test]
async fn test_a_plaintext_send_refused_for_its_token_goes_after_the_refresh() {
    let mock = MatrixMockServer::new().await;
    let client = mock
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    client
        .matrix_auth()
        .restore_session(
            MatrixSession { meta: mock_session_meta(), tokens: mock_session_tokens_with_refresh() },
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();
    let room = mock.sync_joined_room(&client, room_id!("!a:b.c")).await;
    mock.mock_room_state_encryption().expect_any_access_token().plain().mount().await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "access_token": "5678" })))
        .mount(mock.server())
        .await;
    mock.mock_room_send().error_unknown_token(false).mock_once().mount().await;
    let q = room.send_queue();
    let (_, mut watch) = q.subscribe().await.unwrap();
    let mut global_watch = client.send_queue().subscribe();
    q.send(RoomMessageEventContent::text_plain("hello").into()).await.unwrap();
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "hello" });
    assert_update!((global_watch, watch) => error { recoverable = true, txn = txn });
    mock.mock_room_send().expect_any_access_token().ok(event_id!("$42")).mock_once().mount().await;
    q.set_enabled(true);
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$42") });
}

#[async_test]
async fn test_request_wedged_by_a_rejected_token_is_unwedged_on_refresh() {
    let mock = MatrixMockServer::new().await;

    // A session with a refresh token so it can get a working access token back.
    let client = mock.client_builder().unlogged().build().await;
    client
        .matrix_auth()
        .restore_session(
            MatrixSession { meta: mock_session_meta(), tokens: mock_session_tokens_with_refresh() },
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();

    let room_id = room_id!("!a:b.c");
    let room = mock.sync_joined_room(&client, room_id).await;

    let mut errors = client.send_queue().subscribe_errors();
    client.send_queue().set_enabled(true).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (_, mut watch) = q.subscribe().await.unwrap();

    mock.verify_and_reset().await;
    // Changed for Dirac: asked again before each try, also with the new
    // access token.
    mock.mock_room_state_encryption().expect_any_access_token().plain().mount().await;

    // The first /send is answered with a rejected access token, the second one
    // goes through.
    mock.mock_room_send().error_unknown_token(false).mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$42")).mock_once().mount().await;

    q.send(RoomMessageEventContent::text_plain("hello").into()).await.unwrap();

    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "hello" });

    // The request is wedged, and stays that way on its own.
    let report = errors.recv().await.unwrap();
    assert!(!report.is_recoverable);
    assert_update!((global_watch, watch) => error { recoverable = false, txn = txn });
    assert!(watch.is_empty());

    // The session gets a working access token again.
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "5678",
        })))
        .mount(mock.server())
        .await;

    client.matrix_auth().refresh_access_token().await.unwrap();

    // Which is enough for the request to go out, without anyone unwedging it by
    // hand.
    assert_update!((global_watch, watch) => retry { txn = txn });
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$42") });
}

#[async_test]
async fn test_unwedge_reaction() {
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    // The message goes out, the reaction fails unrecoverably, then goes out.
    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;
    mock.mock_room_send().error_too_large().mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$2")).mock_once().mount().await;

    let msg_handle = q.send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();
    let reaction_handle =
        msg_handle.react("👍".to_owned()).await.unwrap().expect("reaction was queued");

    let (msg_txn, _) = assert_update!((global_watch, watch) => local echo { body = "1" });
    let reaction_txn =
        assert_update!((global_watch, watch) => local reaction { key = "👍", parent = msg_txn });
    assert_update!((global_watch, watch) => sent { txn = msg_txn, event_id = event_id!("$1") });
    assert_update!((global_watch, watch) => error { recoverable = false, txn = reaction_txn });

    // The queue stays enabled; only the wedged reaction blocks it.
    assert!(room.send_queue().is_enabled());
    assert!(watch.is_empty());

    reaction_handle.unwedge().await.unwrap();

    assert_update!((global_watch, watch) => retry { txn = reaction_txn });
    assert_update!((global_watch, watch) => sent { txn = reaction_txn, event_id = event_id!("$2") });
}

#[async_test]
async fn test_duplicate_reaction_does_not_wedge_the_queue() {
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (_, mut watch) = q.subscribe().await.unwrap();

    mock.mock_room_state_encryption().plain().mount().await;

    // The message goes out; the server already has this reaction from us (sent
    // from another device while this one was offline), and says so.
    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;
    mock.mock_room_send()
        .respond_with_code_and_json(
            400,
            json!({
                "errcode": "M_DUPLICATE_ANNOTATION",
                "error": "Can't send same reaction twice",
            }),
        )
        .mock_once()
        .mount()
        .await;
    mock.mock_room_send().ok(event_id!("$2")).mock_once().mount().await;

    let msg_handle = q.send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();
    msg_handle.react("👍".to_owned()).await.unwrap().expect("reaction was queued");

    let (msg_txn, _) = assert_update!((global_watch, watch) => local echo { body = "1" });
    let reaction_txn =
        assert_update!((global_watch, watch) => local reaction { key = "👍", parent = msg_txn });
    assert_update!((global_watch, watch) => sent { txn = msg_txn, event_id = event_id!("$1") });

    // The reaction is already there: it's dropped, not wedged.
    assert_update!((global_watch, watch) => cancelled { txn = reaction_txn });

    // So the next message isn't stuck behind it.
    q.send(RoomMessageEventContent::text_plain("2").into()).await.unwrap();
    let (msg2_txn, _) = assert_update!((global_watch, watch) => local echo { body = "2" });
    assert_update!((global_watch, watch) => sent { txn = msg2_txn, event_id = event_id!("$2") });
}

/// A deletion the homeserver always fails at holds nothing back but what acts
/// on the same event, and is tried again whenever the queue is started.
#[async_test]
async fn test_failing_redaction_lets_messages_pass() {
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let (_, mut watch) = q.subscribe().await.unwrap();

    mock.mock_room_state_encryption().plain().mount().await;
    let failure = json!({ "errcode": "M_UNKNOWN", "error": "Internal server error" });
    // Twice, each time with three quick tries.
    mock.mock_room_redact().respond_with_code_and_json(500, failure).up_to_n_times(6).mount().await;
    mock.mock_room_redact().ok(event_id!("$gone")).mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$sent")).mount().await;

    q.set_enabled(false);
    let deletion = q.redact(owned_event_id!("$1"), None).await.unwrap();
    let deletion = deletion.transaction_id().to_owned();
    let reaction = |id: &str| {
        AnyMessageLikeEventContent::Reaction(ReactionEventContent::new(Annotation::new(
            OwnedEventId::try_from(id).unwrap(),
            "👍".to_owned(),
        )))
    };
    let behind = q.send(reaction("$1")).await.unwrap().transaction_id().to_owned();
    let message = q.send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();
    let message = message.transaction_id().to_owned();
    let other = q.send(reaction("$2")).await.unwrap().transaction_id().to_owned();
    q.set_enabled(true);

    let mut next = async || loop {
        let update = timeout(Duration::from_secs(5), watch.recv()).await.expect("in time").unwrap();
        match update {
            RoomSendQueueUpdate::SentEvent { transaction_id, .. } => return (transaction_id, true),
            RoomSendQueueUpdate::SendError { transaction_id, is_recoverable, .. } => {
                assert!(is_recoverable);
                return (transaction_id, false);
            }
            _ => {}
        }
    };
    assert_eq!(next().await, (deletion.clone(), false));
    assert_eq!(next().await, (message, true));
    assert_eq!(next().await, (other, true));

    // A message sent while the deletion waits goes at once.
    assert!(q.is_enabled() && q.needs_restart());
    let message = q.send(RoomMessageEventContent::text_plain("2").into()).await.unwrap();
    assert_eq!(next().await, (message.transaction_id().to_owned(), true));

    q.set_enabled(true);
    assert_eq!(next().await, (deletion.clone(), false));
    q.set_enabled(true);
    assert_eq!(next().await, (deletion, true));
    assert_eq!(next().await, (behind, true));
    assert!(!q.needs_restart());
}

/// What was set aside and is due goes after a bounded number of messages, not
/// only once there are none; the messages keep their order.
#[async_test]
async fn test_what_was_set_aside_goes_between_many_messages() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id!("!a:b.c")).await;
    let q = room.send_queue();
    let (_, mut watch) = q.subscribe().await.unwrap();
    mock.mock_room_state_encryption().plain().mount().await;
    let failure = json!({ "errcode": "M_UNKNOWN", "error": "Internal server error" });
    mock.mock_room_redact().respond_with_code_and_json(500, failure).up_to_n_times(3).mount().await;
    mock.mock_room_redact().ok(event_id!("$gone")).mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$sent")).mount().await;

    let deletion = q.redact(owned_event_id!("$1"), None).await.unwrap();
    let deletion = deletion.transaction_id().to_owned();
    let mut next = async |failed: bool| loop {
        match timeout(Duration::from_secs(5), watch.recv()).await.expect("in time").unwrap() {
            RoomSendQueueUpdate::SentEvent { transaction_id, .. } => return transaction_id,
            RoomSendQueueUpdate::SendError { transaction_id, .. } if failed => {
                return transaction_id;
            }
            _ => {}
        }
    };
    assert_eq!(next(true).await, deletion);
    q.set_enabled(false);
    let mut messages = Vec::new();
    for body in 0..25 {
        let content = RoomMessageEventContent::text_plain(body.to_string());
        messages.push(q.send(content.into()).await.unwrap().transaction_id().to_owned());
    }
    q.set_enabled(true);
    let mut sent = Vec::new();
    for _ in 0..26 {
        sent.push(next(false).await);
    }
    assert_eq!(sent.iter().position(|txn| *txn == deletion), Some(10));
    sent.remove(10);
    assert_eq!(sent, messages);
}

/// The wait the homeserver asked for when it refused a request is kept for
/// whoever did not hear of the refusal; a failure that asks for none ends it.
#[async_test]
async fn test_the_wait_asked_for_is_kept() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id!("!a:b.c")).await;
    let mut errors = client.send_queue().subscribe_errors();
    let q = room.send_queue();
    mock.mock_room_state_encryption().plain().mount().await;
    assert_eq!(q.asked_to_wait(), Duration::ZERO);
    for (asked, least, most) in [(90_000, 80, 90), (7_200_000, 590, 600)] {
        let limited = mock
            .mock_room_send()
            .respond_with_code_and_json(
                429,
                json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "Slow", "retry_after_ms": asked }),
            )
            .mount_as_scoped()
            .await;
        if q.is_enabled() {
            q.send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();
        } else {
            q.set_enabled(true);
        }
        assert!(errors.recv().await.unwrap().is_recoverable);
        let left = q.asked_to_wait();
        assert!(left > Duration::from_secs(least) && left <= Duration::from_secs(most), "{left:?}");
        drop(limited);
    }
    let failure = json!({ "errcode": "M_UNKNOWN", "error": "Internal server error" });
    mock.mock_room_send().respond_with_code_and_json(500, failure).mount().await;
    q.set_enabled(true);
    assert!(errors.recv().await.unwrap().is_recoverable);
    assert_eq!(q.asked_to_wait(), Duration::ZERO);
}

#[async_test]
async fn test_unwedge_redaction() {
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    mock.mock_room_state_encryption().plain().mount().await;

    // The redaction fails unrecoverably, then goes out.
    mock.mock_room_redact().error_too_large().mock_once().mount().await;
    mock.mock_room_redact().ok(event_id!("$2")).mock_once().mount().await;

    let redacts = owned_event_id!("$1");
    let handle = q.redact(redacts.clone(), None).await.unwrap();

    let txn = assert_update!((global_watch, watch) => local echo redaction { redacts = redacts, reason = None });
    assert_update!((global_watch, watch) => error { recoverable = false, txn = txn });

    // The queue stays enabled; only the wedged redaction blocks it.
    assert!(room.send_queue().is_enabled());
    assert!(watch.is_empty());

    handle.unwedge().await.unwrap();

    assert_update!((global_watch, watch) => retry { txn = txn });
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$2") });
}

#[async_test]
async fn test_no_network_access_error_is_recoverable() {
    // This is subtle, but for the `drop(server)` below to be effectful, it
    // needs to not be a pooled wiremock server (the default), which will keep
    // the dropped server in a static. Using the line below will create a "bare"
    // server, which is effectively dropped upon `drop()`.
    let server = wiremock::MockServer::builder().start().await;
    let mock = MatrixMockServer::from_server(server);
    let client = mock.client_builder().build().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let room = mock.sync_joined_room(&client, room_id).await;

    // Dropping the server: any subsequent attempt to connect mimics an
    // unreachable server, which might be caused by missing network.
    drop(mock);

    let mut errors = client.send_queue().subscribe_errors();
    assert!(errors.is_empty());

    // Start with an enabled sending queue.
    client.send_queue().set_enabled(true).await;
    assert!(client.send_queue().is_enabled());

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();

    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    // Queue two messages.
    q.send(RoomMessageEventContent::text_plain("is there anyone around here").into())
        .await
        .unwrap();

    // First message is seen as a local echo.
    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "is there anyone around here" });

    // There will be an error report for the first message, indicating that the
    // error is recoverable: because network is unreachable.
    let report = errors.recv().await.unwrap();
    assert_eq!(report.room_id, room.room_id());
    assert!(report.is_recoverable);

    // The room updates will report the error for the first message as
    // recoverable too.
    assert_update!((global_watch, watch) => error { recoverable=true, txn=txn1});

    // The room queue is disabled, because the error was recoverable.
    assert!(!room.send_queue().is_enabled());
    assert!(client.send_queue().is_enabled());
}

#[async_test]
async fn test_reloading_rooms_with_unsent_events() {
    let store = Arc::new(MemoryStore::new());

    let room_id = room_id!("!a:b.c");
    let room_id2 = room_id!("!d:e.f");

    let server = wiremock::MockServer::start().await;
    let mock = MatrixMockServer::from_server(server);

    let client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess).state_store(store.clone()),
            )
        })
        .build()
        .await;

    // Mark two rooms as joined.
    let room = mock.sync_joined_room(&client, room_id).await;
    let room2 = mock.sync_joined_room(&client, room_id2).await;

    // Globally disable the send queue.
    let q = client.send_queue();
    q.set_enabled(false).await;
    let watch = q.subscribe_errors();

    // Send one message in each room.
    room.send_queue()
        .send(RoomMessageEventContent::text_plain("Hello, World!").into())
        .await
        .unwrap();

    room2
        .send_queue()
        .send(RoomMessageEventContent::text_plain("Hello there too, World!").into())
        .await
        .unwrap();

    // No errors, because the queue has been disabled.
    sleep(Duration::from_millis(300)).await;
    assert!(watch.is_empty());

    mock.verify_and_reset().await;

    {
        // Kill the client, let it close background tasks.
        drop(watch);
        drop(q);
        drop(client);
        sleep(Duration::from_secs(1)).await;
    }

    // Create a new client with the same memory backend. As the send queues are
    // enabled by default, it will respawn tasks for sending events to those two
    // rooms in the background.
    mock.mock_room_state_encryption().plain().mount().await;

    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$2")).mock_once().mount().await;

    let new_client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess).state_store(store),
            )
        })
        .build()
        .await;

    new_client.send_queue().respawn_tasks_for_rooms_with_unsent_requests().await;

    // Let the sending queues process events.
    sleep(Duration::from_secs(1)).await;

    // The real assertion is on the expect(2) on the above Mock.
    mock.verify_and_reset().await;
}

#[async_test]
async fn test_reactions() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    let lock = Arc::new(Mutex::new(0));
    let lock_guard = lock.lock().await;

    let mock_lock = lock.clone();

    mock.mock_room_state_encryption().plain().mount().await;

    mock.mock_room_send()
        .respond_with(move |_req: &Request| {
            // Wait for the signal from the main thread that we can process this
            // query.
            let mock_lock = mock_lock.clone();
            let event_id = std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    let mut event_id = mock_lock.lock().await;
                    let ret = *event_id;
                    *event_id += 1;
                    ret
                })
            })
            .join()
            .unwrap();

            ResponseTemplate::new(200).set_body_json(json!({
                "event_id": format!("${event_id}"),
            }))
        })
        .expect(3)
        .mount()
        .await;

    // Sending of the second emoji has started; abort it, it will result in a
    // redact request.
    mock.mock_room_redact().ok(event_id!("$3")).expect(1).mount().await;

    // Send a message.
    let msg_handle =
        room.send_queue().send(RoomMessageEventContent::text_plain("1").into()).await.unwrap();

    // React to it a few times.
    let emoji_handle =
        msg_handle.react("💯".to_owned()).await.unwrap().expect("first emoji was queued");
    let emoji_handle2 =
        msg_handle.react("🍭".to_owned()).await.unwrap().expect("second emoji was queued");
    let emoji_handle3 =
        msg_handle.react("👍".to_owned()).await.unwrap().expect("fourth emoji was queued");

    let (txn1, _) = assert_update!((global_watch, watch) => local echo { body = "1" });
    let emoji1_txn =
        assert_update!((global_watch, watch) => local reaction { key = "💯", parent = txn1 });
    let emoji2_txn =
        assert_update!((global_watch, watch) => local reaction { key = "🍭", parent = txn1 });
    let emoji3_txn =
        assert_update!((global_watch, watch) => local reaction { key = "👍", parent = txn1 });

    {
        let (local_echoes, _) = q.subscribe().await.unwrap();

        assert_eq!(local_echoes.len(), 4);
        assert_eq!(local_echoes[0].transaction_id, txn1);

        assert_eq!(local_echoes[1].transaction_id, emoji1_txn);
        assert_let!(LocalEchoContent::React { key, applies_to, .. } = &local_echoes[1].content);
        assert_eq!(key, "💯");
        assert_eq!(*applies_to, txn1);

        assert_eq!(local_echoes[2].transaction_id, emoji2_txn);
        assert_let!(LocalEchoContent::React { key, applies_to, .. } = &local_echoes[2].content);
        assert_eq!(key, "🍭");
        assert_eq!(*applies_to, txn1);

        assert_eq!(local_echoes[3].transaction_id, emoji3_txn);
        assert_let!(LocalEchoContent::React { key, applies_to, .. } = &local_echoes[3].content);
        assert_eq!(key, "👍");
        assert_eq!(*applies_to, txn1);
    }

    // Cancel the first reaction before the original event is sent.
    let aborted = emoji_handle.abort().await.unwrap();
    assert!(aborted);
    assert_update!((global_watch, watch) => cancelled { txn = emoji1_txn });
    assert!(watch.is_empty());

    // Let the original event be sent, and re-take the lock immediately so no
    // reactions aren't sent (since the lock is fair).
    drop(lock_guard);
    assert_update!((global_watch, watch) => sent { txn = txn1, event_id = event_id!("$0") });
    let lock_guard = lock.lock().await;
    assert!(watch.is_empty());

    // Abort sending of the second emoji. It was being sent, so it's first
    // cancelled _then_ sent and redacted.
    let aborted = emoji_handle2.abort().await.unwrap();
    assert!(aborted);
    assert_update!((global_watch, watch) => cancelled { txn = emoji2_txn });
    assert!(watch.is_empty());

    // Drop the guard to let the mock server process events.
    drop(lock_guard);

    // Previous emoji has been sent; it will be redacted later.
    assert_update!((global_watch, watch) => sent { txn = emoji2_txn, event_id = event_id!("$1") });

    // The final emoji is sent.
    assert_update!((global_watch, watch) => sent { txn = emoji3_txn, event_id = event_id!("$2") });

    // Cancelling sending of the third emoji fails because it's been sent
    // already.
    assert!(emoji_handle3.abort().await.unwrap().not());

    assert!(watch.is_empty());
}

#[async_test]
async fn test_redaction() {
    let f = EventFactory::new();
    let server = MatrixMockServer::new().await;

    let client = server.client_builder().build().await;

    let room_id = room_id!("!a:b.c");
    // Create a non-empty room, so that the Event Cache is not empty, and we can
    // see the Send Queue injecting events in the Event Cache.
    let room = server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("coucou").sender(User::Alice)),
        )
        .await;

    sleep(Duration::from_millis(500)).await;

    server.mock_room_state_encryption().plain().mount().await;

    let (room_event_cache, _drop_handles) =
        client.event_cache().unwrap().room(room_id).await.unwrap();
    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();

    let queue = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (local_echoes, mut watch) = queue.subscribe().await.unwrap();

    // ----------------------
    //
    // Sanity check: the cache and queue are empty at the start.
    assert_eq!(events.len(), 1);
    assert!(local_echoes.is_empty());
    assert!(watch.is_empty());

    // ----------------------
    //
    // Send a message in the room.
    let content = RoomMessageEventContent::text_plain("hello world");
    let msg_event_id = owned_event_id!("$1");
    server.mock_room_send().ok(msg_event_id.clone()).mock_once().mount().await;
    queue.send(content.into()).await.unwrap();

    // ----------------------
    //
    // Observe the local echo.
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "hello world" });

    // ----------------------
    //
    // The event is sent, at some point.
    assert_update!((global_watch, watch) => sent {
        txn = txn,
        event_id = msg_event_id
    });

    // ----------------------
    //
    // Observe the event getting added to the cache.
    assert_let_timeout!(Ok(RoomEventCacheUpdate::UpdateTimelineEvents(up)) = stream.recv());
    assert_eq!(up.diffs.len(), 1);
    assert_let!(VectorDiff::Append { values } = &up.diffs[0]);
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].event_id().unwrap(), msg_event_id);

    // ----------------------
    //
    // Send a redaction for the event.
    let redacts = msg_event_id.clone();
    let reason = Some("whatever");
    let redaction_event_id = owned_event_id!("$2");
    server.mock_room_redact().ok(redaction_event_id.clone()).mount().await;
    queue.redact(redacts.clone(), reason).await.expect("queuing the redaction works");

    // ----------------------
    //
    // Observe the local echo.
    let txn = assert_update!((global_watch, watch) => local echo redaction { redacts = redacts, reason = reason.map(str::to_owned) });

    // ----------------------
    //
    // The redaction event is sent, at some point.
    assert_update!((global_watch, watch) => sent {
        txn = txn,
        event_id = redaction_event_id
    });

    // ----------------------
    //
    // Observe the redaction getting applied in the cache.
    assert_let_timeout!(Ok(RoomEventCacheUpdate::UpdateTimelineEvents(up)) = stream.recv());
    assert_eq!(up.diffs.len(), 2);
    // The redaction event itself is added.
    assert_let!(VectorDiff::Append { values } = &up.diffs[0]);
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].event_id().unwrap(), redaction_event_id);
    // The target event is now redacted.
    assert_let!(VectorDiff::Set { index: 1, value: redacted_event } = &up.diffs[1]);
    let ev = redacted_event.raw().deserialize().unwrap();
    assert_let!(AnySyncTimelineEvent::MessageLike(AnySyncMessageLikeEvent::RoomMessage(ev)) = ev);
    assert_matches!(ev.as_original(), None);

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_media_uploads() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    client.send_queue().enable_upload_progress(true);
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // ----------------------
    //
    // Create the media to send, with a thumbnail.
    let filename = "surprise.jpeg.exe";
    let content_type = mime::IMAGE_JPEG;
    let data = b"hello world".to_vec();
    let replied_to_event_id = event_id!("$foo:bar.com");

    let thumbnail = Thumbnail {
        data: b"thumbnail".to_vec(),
        content_type: content_type.clone(),
        height: uint!(13),
        width: uint!(37),
        size: uint!(42),
    };

    let attachment_info = AttachmentInfo::Image(BaseImageInfo {
        height: Some(uint!(14)),
        width: Some(uint!(38)),
        size: Some(uint!(43)),
        is_animated: Some(false),
        ..Default::default()
    });

    let size_data = data.len();
    let size_thumbnail = thumbnail.data.len();

    let transaction_id = TransactionId::new();
    let mentions = Mentions::with_user_ids([owned_user_id!("@ivan:sdk.rs")]);
    let config = AttachmentConfig::new()
        .thumbnail(Some(thumbnail))
        .txn_id(transaction_id.clone())
        .caption(Some(TextMessageEventContent::plain("caption")))
        .mentions(Some(mentions.clone()))
        .reply(Some(Reply {
            event_id: replied_to_event_id.into(),
            enforce_thread: matrix_sdk::room::reply::EnforceThread::Threaded(ReplyWithinThread::No),
            add_mentions: AddMentions::Yes,
        }))
        .info(attachment_info);

    // ----------------------
    //
    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;

    let f = EventFactory::new();
    mock.mock_room_event()
        .match_event_id()
        .ok(f
            .text_msg("Send me your attachments")
            .sender(User::Alice)
            .event_id(replied_to_event_id)
            .into())
        .mock_once()
        .mount()
        .await;

    let allow_upload_lock = Arc::new(Mutex::new(()));
    let block_upload = allow_upload_lock.lock().await;

    mock_jpeg_upload(&mock, mxc_uri!("mxc://sdk.rs/thumbnail"), allow_upload_lock.clone())
        .mock_once()
        .mount()
        .await;
    mock_jpeg_upload(&mock, mxc_uri!("mxc://sdk.rs/media"), allow_upload_lock.clone())
        .mock_once()
        .mount()
        .await;

    // ----------------------
    //
    // Send the media.
    assert!(watch.is_empty());
    q.send_attachment(filename, content_type, data, config)
        .await
        .expect("queuing the attachment works");

    // ----------------------
    //
    // Observe the local echo.
    let (txn, send_handle, content) = assert_update!((global_watch, watch) => local echo event);
    assert_eq!(txn, transaction_id);

    // Check mentions.
    let mentions = content.mentions.unwrap();
    assert!(!mentions.room);
    assert_eq!(
        mentions.user_ids.into_iter().collect::<Vec<_>>(),
        vec![owned_user_id!("@ivan:sdk.rs")]
    );

    // Check relations.
    assert_let!(Some(Relation::Thread(thread)) = content.relates_to);
    assert_eq!(thread.event_id, replied_to_event_id);
    assert_eq!(thread.in_reply_to.unwrap().event_id, replied_to_event_id);
    assert!(thread.is_falling_back);

    // Check metadata.
    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.body, "caption");
    assert!(img_content.formatted_caption().is_none());
    assert_eq!(img_content.filename.as_deref().unwrap(), filename);

    let info = img_content.info.unwrap();
    assert_eq!(info.height, Some(uint!(14)));
    assert_eq!(info.width, Some(uint!(38)));
    assert_eq!(info.size, Some(uint!(43)));
    assert_eq!(info.mimetype.as_deref(), Some("image/jpeg"));
    assert!(info.blurhash.is_none());
    assert_eq!(info.is_animated, Some(false));

    // Check the data source: it should reference the send queue local storage.
    let local_source = img_content.source;
    assert_let!(MediaSource::Plain(mxc) = &local_source);
    assert!(mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");

    // The media is immediately available from the cache.
    let file_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: local_source, format: MediaFormat::File },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(file_media, b"hello world");

    // ----------------------
    //
    // Thumbnail.

    // Check metadata.
    let tinfo = info.thumbnail_info.unwrap();
    assert_eq!(tinfo.height, Some(uint!(13)));
    assert_eq!(tinfo.width, Some(uint!(37)));
    assert_eq!(tinfo.size, Some(uint!(42)));
    assert_eq!(tinfo.mimetype.as_deref(), Some("image/jpeg"));

    // Check the thumbnail source: it should reference the send queue local
    // storage.
    let local_thumbnail_source = info.thumbnail_source.unwrap();
    assert_let!(MediaSource::Plain(mxc) = &local_thumbnail_source);
    assert!(mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");

    let thumbnail_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: local_thumbnail_source.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media, b"thumbnail");

    // The format should be ignored when requesting a local media.
    let thumbnail_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: local_thumbnail_source.clone(),
                format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(
                    tinfo.width.unwrap(),
                    tinfo.height.unwrap(),
                )),
            },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media, b"thumbnail");

    // ----------------------
    //
    // Send handle operations.

    // This operation should be invalid, we shouldn't turn a media into a
    // message.
    assert_matches!(
        send_handle.edit(RoomMessageEventContent::text_plain("hi").into()).await,
        Err(RoomSendQueueStorageError::OperationNotImplementedYet)
    );

    // ----------------------
    //
    // Let the upload progress.
    assert!(watch.is_empty());
    drop(block_upload);

    assert_update!((global_watch, watch) => uploaded_with_progress {
        related_to = transaction_id,
        mxc = mxc_uri!("mxc://sdk.rs/thumbnail"),
        index = 0,
        progress_start = None,
        progress_end = size_thumbnail,
        progress_total = size_data + size_thumbnail
    });

    assert_update!((global_watch, watch) => uploaded_with_progress {
        related_to = transaction_id,
        mxc = mxc_uri!("mxc://sdk.rs/media"),
        index = 0,
        progress_start = Some(size_thumbnail),
        progress_end = size_data + size_thumbnail,
        progress_total = size_data + size_thumbnail
    });

    let edit_msg = assert_update!((global_watch, watch) => edit local echo {
        txn = transaction_id
    });
    assert_let!(MessageType::Image(new_content) = edit_msg.msgtype);

    assert_let!(MediaSource::Plain(new_uri) = &new_content.source);
    assert_eq!(new_uri, "mxc://sdk.rs/media");

    let file_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: new_content.source.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect("media should be found with its final MXC uri in the cache");
    assert_eq!(file_media, b"hello world");

    let new_thumbnail_source =
        new_content.info.as_ref().unwrap().thumbnail_source.as_ref().unwrap();
    assert_let!(MediaSource::Plain(new_uri) = new_thumbnail_source);
    assert_eq!(new_uri, "mxc://sdk.rs/thumbnail");

    // The thumbnail can be retrieved as a file, using its own MXC URI:
    let thumbnail_media_as_file = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: new_thumbnail_source.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media_as_file, b"thumbnail");

    // The thumbnail can be retrieved as a thumbnail of itself, using the sent
    // media MXC URI:
    let thumbnail_media_as_thumbnail = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: new_thumbnail_source.clone(),
                format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(uint!(37), uint!(13))),
            },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media_as_thumbnail, b"thumbnail");

    // The local URI for the thumbnail does not work anymore (it's been
    // renamed).
    client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: local_thumbnail_source, format: MediaFormat::File },
            true,
        )
        .await
        .expect_err("media with local URI should not be found");

    // The event is sent, at some point.
    assert_update!((global_watch, watch) => sent {
        txn = transaction_id,
        event_id = event_id!("$1")
    });
    // That's all, folks!
    assert!(watch.is_empty());
}

#[cfg(feature = "unstable-msc4274")]
#[async_test]
async fn test_gallery_uploads() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // ----------------------
    //
    // Create the medias to send, with thumbnails.
    let filename1 = "surprise.jpeg.exe";
    let content_type1 = mime::IMAGE_JPEG;
    let data1 = b"hello world".to_vec();

    let filename2 = "onemore.jpeg.exe";
    let content_type2 = mime::IMAGE_JPEG;
    let data2 = b"hello again".to_vec();

    let replied_to_event_id = event_id!("$foo:bar.com");

    let thumbnail1 = Thumbnail {
        data: b"thumbnail".to_vec(),
        content_type: content_type1.clone(),
        height: uint!(13),
        width: uint!(37),
        size: uint!(42),
    };

    let thumbnail2 = Thumbnail {
        data: b"another thumbnail".to_vec(),
        content_type: content_type2.clone(),
        height: uint!(15),
        width: uint!(39),
        size: uint!(44),
    };

    let attachment_info1 = AttachmentInfo::Image(BaseImageInfo {
        height: Some(uint!(14)),
        width: Some(uint!(38)),
        size: Some(uint!(43)),
        is_animated: Some(false),
        ..Default::default()
    });

    let attachment_info2 = AttachmentInfo::Image(BaseImageInfo {
        height: Some(uint!(16)),
        width: Some(uint!(40)),
        size: Some(uint!(45)),
        is_animated: Some(false),
        ..Default::default()
    });

    let transaction_id = TransactionId::new();
    let mentions = Mentions::with_user_ids([owned_user_id!("@ivan:sdk.rs")]);
    let extra_content = serde_json::Map::from_iter([
        ("com.example.key".to_owned(), json!("gallery")),
        // The gallery's own body must win over a conflicting extra value.
        ("body".to_owned(), json!("override attempt")),
        ("itemtypes".to_owned(), json!([{ "body": "override attempt" }])),
    ]);
    let gallery = GalleryConfig::new()
        .txn_id(transaction_id.clone())
        .add_item(GalleryItemInfo {
            attachment_info: attachment_info1,
            content_type: content_type1,
            filename: filename1.into(),
            data: data1,
            thumbnail: Some(thumbnail1),
            caption: Some(TextMessageEventContent::plain("caption1")),
            extra_content: Some(serde_json::Map::from_iter([
                ("org.matrix.msc2448.is_spoiler".to_owned(), json!(true)),
                ("body".to_owned(), json!("override attempt")),
                ("url".to_owned(), json!("mxc://example.org/override")),
                ("itemtype".to_owned(), json!("m.file")),
                (
                    "info".to_owned(),
                    json!({
                        "com.example.nested": "image",
                        "mimetype": "override attempt",
                    }),
                ),
            ])),
        })
        .add_item(GalleryItemInfo {
            attachment_info: attachment_info2,
            content_type: content_type2,
            filename: filename2.into(),
            data: data2,
            thumbnail: Some(thumbnail2),
            caption: Some(TextMessageEventContent::plain("caption2")),
            extra_content: None,
        })
        .caption(Some(TextMessageEventContent::plain("caption")))
        .mentions(Some(mentions.clone()))
        .reply(Some(Reply {
            event_id: replied_to_event_id.into(),
            enforce_thread: matrix_sdk::room::reply::EnforceThread::Threaded(ReplyWithinThread::No),
            add_mentions: AddMentions::Yes,
        }))
        .extra_content(Some(extra_content));

    // ----------------------
    //
    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    let sent_body = Arc::new(std::sync::Mutex::new(None));
    let sent_body_clone = sent_body.clone();
    mock.mock_room_send()
        .respond_with(move |req: &Request| {
            *sent_body_clone.lock().unwrap() =
                Some(serde_json::from_slice::<serde_json::Value>(&req.body).unwrap());
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$1" }))
        })
        .mock_once()
        .mount()
        .await;

    let f = EventFactory::new();
    mock.mock_room_event()
        .match_event_id()
        .ok(f
            .text_msg("Send me your galleries")
            .sender(User::Alice)
            .event_id(replied_to_event_id)
            .into())
        .mock_once()
        .mount()
        .await;

    let allow_upload_lock = Arc::new(Mutex::new(()));
    let block_upload = allow_upload_lock.lock().await;

    mock_jpeg_upload(&mock, mxc_uri!("mxc://sdk.rs/thumbnail1"), allow_upload_lock.clone())
        .mock_once()
        .mount()
        .await;
    mock_jpeg_upload(&mock, mxc_uri!("mxc://sdk.rs/media1"), allow_upload_lock.clone())
        .mock_once()
        .mount()
        .await;
    mock_jpeg_upload(&mock, mxc_uri!("mxc://sdk.rs/thumbnail2"), allow_upload_lock.clone())
        .mock_once()
        .mount()
        .await;
    mock_jpeg_upload(&mock, mxc_uri!("mxc://sdk.rs/media2"), allow_upload_lock.clone())
        .mock_once()
        .mount()
        .await;

    // ----------------------
    //
    // Send the media.
    assert!(watch.is_empty());
    q.send_gallery(gallery).await.expect("queuing the gallery works");

    let (local_echoes, _) = q.subscribe().await.unwrap();
    assert_let!(LocalEchoContent::Event { serialized_event, .. } = &local_echoes[0].content);
    let local_content: serde_json::Value = serialized_event.raw().0.deserialize_as().unwrap();
    assert_eq!(local_content["com.example.key"], "gallery");
    assert_eq!(local_content["itemtypes"][0]["org.matrix.msc2448.is_spoiler"], true);
    assert!(local_content["itemtypes"][1].get("org.matrix.msc2448.is_spoiler").is_none());
    assert_eq!(local_content["itemtypes"][0]["body"], "caption1");
    assert!(
        local_content["itemtypes"][0]["url"]
            .as_str()
            .unwrap()
            .starts_with("mxc://send-queue.localhost/")
    );

    // ----------------------
    //
    // Observe the local echo.
    let (txn, send_handle, content) = assert_update!((global_watch, watch) => local echo event);
    assert_eq!(txn, transaction_id);

    // Check mentions.
    let mentions = content.mentions.unwrap();
    assert!(!mentions.room);
    assert_eq!(
        mentions.user_ids.into_iter().collect::<Vec<_>>(),
        vec![owned_user_id!("@ivan:sdk.rs")]
    );

    // Check relations.
    assert_let!(Some(Relation::Thread(thread)) = content.relates_to);
    assert_eq!(thread.event_id, replied_to_event_id);
    assert_eq!(thread.in_reply_to.unwrap().event_id, replied_to_event_id);
    assert!(thread.is_falling_back);

    // Check metadata.
    assert_let!(MessageType::Gallery(gallery_content) = content.msgtype);
    assert_eq!(gallery_content.body, "caption");
    assert!(gallery_content.formatted.is_none());
    assert_eq!(gallery_content.itemtypes.len(), 2);

    // ----------------------
    //
    // Media 1.
    assert_let!(GalleryItemType::Image(img_content) = gallery_content.itemtypes.first().unwrap());
    assert_eq!(img_content.filename.as_deref().unwrap(), filename1);
    assert_eq!(img_content.body, "caption1");

    let info = img_content.info.as_ref().unwrap();
    assert_eq!(info.height, Some(uint!(14)));
    assert_eq!(info.width, Some(uint!(38)));
    assert_eq!(info.size, Some(uint!(43)));
    assert_eq!(info.mimetype.as_deref(), Some("image/jpeg"));
    assert!(info.blurhash.is_none());
    assert_eq!(info.is_animated, Some(false));

    // Check the data source: it should reference the send queue local storage.
    let local_source = img_content.source.clone();
    assert_let!(MediaSource::Plain(mxc) = &local_source);
    assert!(mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");

    // The media is immediately available from the cache.
    let file_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: local_source, format: MediaFormat::File },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(file_media, b"hello world");

    // ----------------------
    //
    // Thumbnail 1.

    // Check metadata.
    let tinfo = info.thumbnail_info.as_ref().unwrap();
    assert_eq!(tinfo.height, Some(uint!(13)));
    assert_eq!(tinfo.width, Some(uint!(37)));
    assert_eq!(tinfo.size, Some(uint!(42)));
    assert_eq!(tinfo.mimetype.as_deref(), Some("image/jpeg"));

    // Check the thumbnail source: it should reference the send queue local
    // storage.
    let local_thumbnail_source1 = info.thumbnail_source.as_ref().unwrap();
    assert_let!(MediaSource::Plain(mxc) = &local_thumbnail_source1);
    assert!(mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");

    let thumbnail_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: local_thumbnail_source1.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media, b"thumbnail");

    // The format should be ignored when requesting a local media.
    let thumbnail_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: local_thumbnail_source1.clone(),
                format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(
                    tinfo.width.unwrap(),
                    tinfo.height.unwrap(),
                )),
            },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media, b"thumbnail");

    // ----------------------
    //
    // Media 2.
    assert_let!(GalleryItemType::Image(img_content) = gallery_content.itemtypes.get(1).unwrap());
    assert_eq!(img_content.filename.as_deref().unwrap(), filename2);
    assert_eq!(img_content.body, "caption2");

    let info = img_content.info.as_ref().unwrap();
    assert_eq!(info.height, Some(uint!(16)));
    assert_eq!(info.width, Some(uint!(40)));
    assert_eq!(info.size, Some(uint!(45)));
    assert_eq!(info.mimetype.as_deref(), Some("image/jpeg"));
    assert!(info.blurhash.is_none());
    assert_eq!(info.is_animated, Some(false));

    // Check the data source: it should reference the send queue local storage.
    let local_source = img_content.source.clone();
    assert_let!(MediaSource::Plain(mxc) = &local_source);
    assert!(mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");

    // The media is immediately available from the cache.
    let file_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: local_source, format: MediaFormat::File },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(file_media, b"hello again");

    // ----------------------
    //
    // Thumbnail 2.

    // Check metadata.
    let tinfo = info.thumbnail_info.as_ref().unwrap();
    assert_eq!(tinfo.height, Some(uint!(15)));
    assert_eq!(tinfo.width, Some(uint!(39)));
    assert_eq!(tinfo.size, Some(uint!(44)));
    assert_eq!(tinfo.mimetype.as_deref(), Some("image/jpeg"));

    // Check the thumbnail source: it should reference the send queue local
    // storage.
    let local_thumbnail_source2 = info.thumbnail_source.as_ref().unwrap();
    assert_let!(MediaSource::Plain(mxc) = &local_thumbnail_source2);
    assert!(mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");

    let thumbnail_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: local_thumbnail_source2.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media, b"another thumbnail");

    // The format should be ignored when requesting a local media.
    let thumbnail_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: local_thumbnail_source2.clone(),
                format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(
                    tinfo.width.unwrap(),
                    tinfo.height.unwrap(),
                )),
            },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media, b"another thumbnail");

    // ----------------------
    //
    // Send handle operations.

    // This operation should be invalid, we shouldn't turn a gallery into a
    // message.
    assert_matches!(
        send_handle.edit(RoomMessageEventContent::text_plain("hi").into()).await,
        Err(RoomSendQueueStorageError::OperationNotImplementedYet)
    );

    // ----------------------
    //
    // Let the upload progress.
    assert!(watch.is_empty());
    drop(block_upload);

    assert_update!((global_watch, watch) => uploaded {
        related_to = transaction_id,
        mxc = mxc_uri!("mxc://sdk.rs/thumbnail1")
    });

    assert_update!((global_watch, watch) => uploaded {
        related_to = transaction_id,
        mxc = mxc_uri!("mxc://sdk.rs/media1")
    });

    assert_update!((global_watch, watch) => uploaded {
        related_to = transaction_id,
        mxc = mxc_uri!("mxc://sdk.rs/thumbnail2")
    });

    assert_update!((global_watch, watch) => uploaded {
        related_to = transaction_id,
        mxc = mxc_uri!("mxc://sdk.rs/media2")
    });

    let edit_msg = assert_update!((global_watch, watch) => edit local echo {
        txn = transaction_id
    });
    assert_let!(MessageType::Gallery(gallery_content) = edit_msg.msgtype);
    assert_eq!(gallery_content.itemtypes.len(), 2);

    // ----------------------
    //
    // Media & thumbnail 1.
    assert_let!(GalleryItemType::Image(new_content) = gallery_content.itemtypes.first().unwrap());

    assert_let!(MediaSource::Plain(new_uri) = &new_content.source);
    assert_eq!(new_uri, "mxc://sdk.rs/media1");

    let file_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: new_content.source.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect("media should be found with its final MXC uri in the cache");
    assert_eq!(file_media, b"hello world");

    let new_thumbnail_source = new_content.info.clone().unwrap().thumbnail_source.unwrap();
    assert_let!(MediaSource::Plain(new_uri) = &new_thumbnail_source);
    assert_eq!(new_uri, "mxc://sdk.rs/thumbnail1");

    let thumbnail_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: new_thumbnail_source, format: MediaFormat::File },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media, b"thumbnail");

    // The local URI does not work anymore.
    client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: local_thumbnail_source1.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect_err("media with local URI should not be found");

    // ----------------------
    //
    // Media & thumbnail 2.
    assert_let!(GalleryItemType::Image(new_content) = gallery_content.itemtypes.get(1).unwrap());

    assert_let!(MediaSource::Plain(new_uri) = &new_content.source);
    assert_eq!(new_uri, "mxc://sdk.rs/media2");

    let file_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: new_content.source.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect("media should be found with its final MXC uri in the cache");
    assert_eq!(file_media, b"hello again");

    let new_thumbnail_source = new_content.info.clone().unwrap().thumbnail_source.unwrap();
    assert_let!(MediaSource::Plain(new_uri) = &new_thumbnail_source);
    assert_eq!(new_uri, "mxc://sdk.rs/thumbnail2");

    let thumbnail_media = client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: new_thumbnail_source, format: MediaFormat::File },
            true,
        )
        .await
        .expect("media should be found");
    assert_eq!(thumbnail_media, b"another thumbnail");

    // The local URI does not work anymore.
    client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: local_thumbnail_source2.clone(),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .expect_err("media with local URI should not be found");

    // The event is sent, at some point.
    assert_update!((global_watch, watch) => sent {
        txn = transaction_id,
        event_id = event_id!("$1")
    });
    let sent_body = sent_body.lock().unwrap().take().unwrap();
    assert_eq!(sent_body["com.example.key"], "gallery");
    assert_eq!(sent_body["body"], "caption");
    assert_eq!(sent_body["itemtypes"][0]["org.matrix.msc2448.is_spoiler"], true);
    assert!(sent_body["itemtypes"][1].get("org.matrix.msc2448.is_spoiler").is_none());
    assert_eq!(sent_body["itemtypes"][0]["body"], "caption1");
    assert_eq!(sent_body["itemtypes"][0]["itemtype"], "m.image");
    assert_eq!(sent_body["itemtypes"][0]["url"], "mxc://sdk.rs/media1");
    assert_eq!(sent_body["itemtypes"][0]["info"]["mimetype"], "image/jpeg");
    assert_eq!(sent_body["itemtypes"][0]["info"]["com.example.nested"], "image");

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_media_upload_with_extra_content() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // ----------------------
    //
    // Create the media to send, with extra content fields.
    let mut extra_content = serde_json::Map::new();
    extra_content.insert("com.example.key".to_owned(), json!("@alice:example.org"));
    // Extra fields must never override the fields of the media event itself.
    extra_content.insert("body".to_owned(), json!("override attempt"));
    // Objects the event already has are merged into, without overriding its own
    // values.
    extra_content.insert(
        "info".to_owned(),
        json!({ "com.example.nested": { "title": "hello" }, "mimetype": "override attempt" }),
    );

    let config = AttachmentConfig::new()
        .caption(Some(TextMessageEventContent::plain("caption")))
        .extra_content(Some(extra_content));

    // ----------------------
    //
    // Prepare endpoints, capturing the body of the send request.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://sdk.rs/media")).mock_once().mount().await;

    let sent_body = Arc::new(std::sync::Mutex::new(None));
    let sent_body_clone = sent_body.clone();
    mock.mock_room_send()
        .respond_with(move |req: &Request| {
            *sent_body_clone.lock().unwrap() =
                Some(serde_json::from_slice::<serde_json::Value>(&req.body).unwrap());
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$1" }))
        })
        .mock_once()
        .mount()
        .await;

    // ----------------------
    //
    // Send the media and wait for it to be sent.
    q.send_attachment("village.jpg", mime::IMAGE_JPEG, b"hello world".to_vec(), config)
        .await
        .expect("queuing the attachment works");

    let (txn, _send_handle, _content) = assert_update!((global_watch, watch) => local echo event);
    assert_update!((global_watch, watch) => uploaded {
        related_to = txn,
        mxc = mxc_uri!("mxc://sdk.rs/media")
    });
    assert_update!((global_watch, watch) => edit local echo { txn = txn });
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$1") });

    // The extra field was included in the sent event, and the media event's own
    // fields were left untouched.
    let body = sent_body.lock().unwrap().take().unwrap();
    assert_eq!(body["com.example.key"], json!("@alice:example.org"));
    assert_eq!(body["body"], json!("caption"));
    assert_eq!(body["url"], json!("mxc://sdk.rs/media"));
    assert_eq!(body["info"]["com.example.nested"], json!({ "title": "hello" }));
    assert_eq!(body["info"]["mimetype"], json!("image/jpeg"));
}

// Changed for Dirac: a media upload in a room that turned encryption on while
// this device was away goes up encrypted, also before sync has told.
#[cfg(feature = "e2e-encryption")]
#[async_test]
async fn test_media_upload_asks_whether_the_room_turned_encryption_on() {
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    // The store knows the room as unencrypted.
    {
        let _plain = mock.mock_room_state_encryption().plain().mount_as_scoped().await;
        room.request_encryption_state().await.unwrap();
    }
    assert!(!room.latest_encryption_state().await.unwrap().is_encrypted());

    // While this device was away, the room turned encryption on; sync has not
    // told yet.
    mock.mock_room_state_encryption().encrypted().mount().await;
    mock.mock_authenticated_media_config().ok_default().mount().await;
    let uploaded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let uploaded_clone = uploaded.clone();
    mock.mock_upload()
        .expect_mime_type("application/octet-stream")
        .respond_with(move |req: &Request| {
            uploaded_clone.lock().unwrap().push(req.body.clone());
            ResponseTemplate::new(200).set_body_json(json!({ "content_uri": "mxc://sdk.rs/media" }))
        })
        .mock_once()
        .mount()
        .await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    q.send_attachment("village.jpg", mime::IMAGE_JPEG, b"hello world".to_vec(), Default::default())
        .await
        .expect("queuing the attachment works");

    let (txn, _send_handle, _content) = assert_update!((global_watch, watch) => local echo event);
    assert_let!(
        Ok(Ok(RoomSendQueueUpdate::MediaUpload { related_to, file, .. })) =
            timeout(Duration::from_secs(1), watch.recv()).await
    );
    assert_eq!(related_to, txn);
    assert_let!(Some(MediaSource::Encrypted(file)) = file);
    assert_eq!(file.url, mxc_uri!("mxc://sdk.rs/media"));

    // What went up is encrypted.
    let uploaded = uploaded.lock().unwrap().clone();
    assert_eq!(uploaded.len(), 1);
    assert_ne!(uploaded[0], b"hello world".to_vec());
    assert!(room.latest_encryption_state().await.unwrap().is_encrypted());
}

// Changed for Dirac: a failed upload in plain form is not sent again in plain
// form by the HTTP client: the next attempt first asks again whether the room
// turned encryption on.
#[cfg(feature = "e2e-encryption")]
#[async_test]
async fn test_failed_plain_upload_asks_again_before_the_next_attempt() {
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_authenticated_media_config().ok_default().mount().await;

    let uploaded = Arc::new(std::sync::Mutex::new(Vec::new()));

    // The room has no encryption when the first attempt asks, and that
    // attempt fails.
    let plain = mock.mock_room_state_encryption().plain().mount_as_scoped().await;
    let recorded = uploaded.clone();
    let failing = mock
        .mock_upload()
        .respond_with(move |req: &Request| {
            recorded.lock().unwrap().push(req.body.clone());
            ResponseTemplate::new(500)
                .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "try again" }))
        })
        .mount_as_scoped()
        .await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    q.send_attachment("village.jpg", mime::IMAGE_JPEG, b"hello world".to_vec(), Default::default())
        .await
        .expect("queuing the attachment works");
    let (txn, _send_handle, _content) = assert_update!((global_watch, watch) => local echo event);
    assert_update!((global_watch, watch) => error { recoverable=true, txn=txn });
    assert!(q.is_enabled().not());
    assert_eq!(uploaded.lock().unwrap().as_slice(), [b"hello world".to_vec()], "tried once");

    // Before the next attempt, the room turned encryption on.
    drop(plain);
    drop(failing);
    mock.mock_room_state_encryption().encrypted().mount().await;
    let recorded = uploaded.clone();
    mock.mock_upload()
        .respond_with(move |req: &Request| {
            recorded.lock().unwrap().push(req.body.clone());
            ResponseTemplate::new(200).set_body_json(json!({ "content_uri": "mxc://sdk.rs/media" }))
        })
        .mock_once()
        .mount()
        .await;
    q.set_enabled(true);

    assert_let!(
        Ok(Ok(RoomSendQueueUpdate::MediaUpload { related_to, file, .. })) =
            timeout(Duration::from_secs(1), watch.recv()).await
    );
    assert_eq!(related_to, txn);
    assert_let!(Some(MediaSource::Encrypted(_)) = file);
    let uploaded = uploaded.lock().unwrap().clone();
    assert_eq!(uploaded.len(), 2);
    assert_ne!(uploaded[1], b"hello world".to_vec());
}

#[async_test]
async fn test_media_upload_retry() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    let mut global_watch = client.send_queue().subscribe();

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;

    // Fail the first attempt. Changed for Dirac: an upload in plain form is
    // tried once per check of the room's encryption.
    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .error500()
        .up_to_n_times(1)
        .expect(1)
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());
    let (_handle, filename) = queue_attachment_no_thumbnail(&q).await;

    // Observe the local echo.
    let (event_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.body, filename);

    // Let the upload stumble and the queue disable itself.
    let error = assert_update!((global_watch, watch) => error { recoverable=true, txn=event_txn });
    let error = error.as_client_api_error().unwrap();
    assert_eq!(error.status_code, 500);
    assert!(q.is_enabled().not());

    // Mount the mock for the upload and sending the event.
    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://sdk.rs/media"))
        .mock_once()
        .mount()
        .await;
    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;

    // Restart the send queue.
    q.set_enabled(true);

    assert_update!((global_watch, watch) => uploaded {
        related_to = event_txn,
        mxc = mxc_uri!("mxc://sdk.rs/media")
    });

    let edit_msg = assert_update!((global_watch, watch) => edit local echo {
        txn = event_txn
    });
    assert_let!(MessageType::Image(new_content) = edit_msg.msgtype);
    assert_let!(MediaSource::Plain(new_uri) = &new_content.source);
    assert_eq!(new_uri, "mxc://sdk.rs/media");

    // The event is sent, at some point.
    assert_update!((global_watch, watch) => sent {
        txn = event_txn,
        event_id = event_id!("$1")
    });

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_media_upload_retry_with_520_http_status_code() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    let mut global_watch = client.send_queue().subscribe();

    // Prepare endpoints.
    mock.mock_room_state_encryption().plain().mount().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    // Fail with a 520 http status code, once. Changed for Dirac: an upload in
    // plain form is tried once per check of the room's encryption.
    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .respond_with_code_and_json(520, json!({}))
        .up_to_n_times(1)
        .expect(1)
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());
    let (_handle, filename) = queue_attachment_no_thumbnail(&q).await;

    // Observe the local echo.
    let (event_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.body, filename);

    // A 520 is a transient (recoverable) server error: let the upload stumble
    // and the queue disable itself, keeping the request in the queue.
    let error = assert_update!((global_watch, watch) => error { recoverable=true, txn=event_txn });
    let error = error.as_client_api_error().unwrap();
    assert_eq!(error.status_code, 520);
    assert!(q.is_enabled().not());

    // Mount the mock for the upload and sending the event.
    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://sdk.rs/media"))
        .mock_once()
        .mount()
        .await;
    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;

    // Restarting the send queue retries the upload, which succeeds this time.
    q.set_enabled(true);

    assert_update!((global_watch, watch) => uploaded {
        related_to = event_txn,
        mxc = mxc_uri!("mxc://sdk.rs/media")
    });

    assert_update!((global_watch, watch) => edit local echo { txn = event_txn });

    // The event is sent, at some point.
    assert_update!((global_watch, watch) => sent {
        txn = event_txn,
        event_id = event_id!("$1")
    });

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_unwedging_media_upload() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    let mut global_watch = client.send_queue().subscribe();

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;

    // Fail for the first attempt with an error indicating the media's too
    // large, wedging the upload.
    mock.mock_upload().error_too_large().mock_once().mount().await;

    // Send the media.
    assert!(watch.is_empty());
    let (_handle, filename) = queue_attachment_no_thumbnail(&q).await;

    // Observe the local echo.
    let (event_txn, send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.body, filename);

    // Although the actual error happens on the file upload transaction id, it
    // must be reported with the _event_ transaction id.
    let error = assert_update!((global_watch, watch) => error { recoverable=false, txn=event_txn });
    let error = error.as_client_api_error().unwrap();
    assert_eq!(error.status_code, 413);
    assert!(q.is_enabled());

    // The wedged upload is reflected on the media event's local echo: a client
    // restarting here must see the media as failed, not as still being sent.
    let (local_echoes, _) = q.subscribe().await.unwrap();
    assert_eq!(local_echoes.len(), 1);
    assert_let!(LocalEchoContent::Event { send_error, .. } = &local_echoes[0].content);
    assert!(send_error.is_some());

    // Mount the mock for the upload and sending the event.
    mock.mock_upload().ok(mxc_uri!("mxc://sdk.rs/media")).mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;

    // Unwedge the upload.
    send_handle.unwedge().await.unwrap();

    // Observe the notification for the retry itself.
    assert_update!((global_watch, watch) => retry { txn = event_txn });

    // Observe the upload succeeding at some point.
    assert_update!((global_watch, watch) => uploaded { related_to = event_txn, mxc = mxc_uri!("mxc://sdk.rs/media") });

    let edit_msg = assert_update!((global_watch, watch) => edit local echo { txn = event_txn });
    assert_let!(MessageType::Image(new_content) = edit_msg.msgtype);
    assert_let!(MediaSource::Plain(new_uri) = &new_content.source);
    assert_eq!(new_uri, "mxc://sdk.rs/media");

    // The event is sent, at some point.
    assert_update!((global_watch, watch) => sent { txn = event_txn, event_id = event_id!("$1") });

    // That's all, folks!
    assert!(watch.is_empty());
}

#[cfg(feature = "unstable-msc4274")]
#[async_test]
async fn test_wedged_gallery_upload_error_is_reflected_on_local_echo() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    let mut global_watch = client.send_queue().subscribe();

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;

    // The upload fails with an error indicating the media's too large, wedging
    // it.
    mock.mock_upload().error_too_large().mock_once().mount().await;

    // Send a single-item gallery, without a thumbnail.
    let gallery = GalleryConfig::new().add_item(GalleryItemInfo {
        attachment_info: AttachmentInfo::Image(BaseImageInfo::default()),
        content_type: mime::IMAGE_JPEG,
        filename: "surprise.jpeg.exe".into(),
        data: b"hello world".to_vec(),
        thumbnail: None,
        caption: None,
        extra_content: None,
    });

    assert!(watch.is_empty());
    q.send_gallery(gallery).await.expect("queuing the gallery works");

    let (event_txn, _send_handle, _content) =
        assert_update!((global_watch, watch) => local echo event);

    // Although the actual error happens on the file upload transaction id, it
    // must be reported with the _event_ transaction id.
    let error = assert_update!((global_watch, watch) => error { recoverable=false, txn=event_txn });
    assert_eq!(error.as_client_api_error().unwrap().status_code, 413);
    assert!(q.is_enabled());

    // The wedged upload is reflected on the gallery event's local echo: a
    // client restarting here must see the gallery as failed, not as still being
    // sent.
    let (local_echoes, _) = q.subscribe().await.unwrap();
    assert_eq!(local_echoes.len(), 1);
    assert_let!(LocalEchoContent::Event { send_error, .. } = &local_echoes[0].content);
    assert!(send_error.is_some());
}

/// Aborts an ongoing media upload and checks post-conditions:
///
/// - we could abort
/// - we get the notification about the aborted upload
/// - the medias aren't present in the cache store
async fn abort_and_verify(
    client: &Client,
    global_watch: &mut Receiver<SendQueueUpdate>,
    watch: &mut Receiver<RoomSendQueueUpdate>,
    img_content: ImageMessageEventContent,
    upload_handle: SendHandle,
    upload_txn: OwnedTransactionId,
) {
    let file_source = img_content.source;
    let info = img_content.info.unwrap();
    let thumbnail_source = info.thumbnail_source.unwrap();

    let aborted = upload_handle.abort().await.unwrap();
    assert!(aborted, "upload must have been aborted");

    assert_update!((global_watch, watch) => cancelled { txn = upload_txn });

    // The event cache doesn't contain the medias anymore.
    client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: file_source, format: MediaFormat::File },
            true,
        )
        .await
        .unwrap_err();

    client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: thumbnail_source, format: MediaFormat::File },
            true,
        )
        .await
        .unwrap_err();
}

#[async_test]
async fn test_media_event_is_sent_in_order() {
    // Test that despite happening in multiple requests, sending a media
    // maintains the ordering.
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
    let mut global_watch = client.send_queue().subscribe();

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://sdk.rs/media")).mock_once().mount().await;

    assert!(watch.is_empty());

    {
        // 1. Send a text message that will get wedged.
        mock.mock_room_send().error_too_large().mock_once().mount().await;
        let handle = q.send(RoomMessageEventContent::text_plain("error").into()).await.unwrap();
        let (text_txn, _send_handle) =
            assert_update!((global_watch, watch) => local echo { body = "error" });
        assert_update!((global_watch, watch) => error { recoverable = false, txn = text_txn });

        // The wedged message would block the queue, so cancel it.
        assert!(handle.abort().await.unwrap());
        assert_update!((global_watch, watch) => cancelled { txn = text_txn });
    }

    // Re-enable the send queue after the permanent error.
    q.set_enabled(true);

    // We'll then send a media event, and then a text event with success.
    mock.mock_room_send().ok(event_id!("$media")).mock_once().mount().await;
    mock.mock_room_send().ok(event_id!("$text")).mock_once().mount().await;

    // 2. Queue the media.
    let (_handle, filename) = queue_attachment_no_thumbnail(&q).await;

    // 3. Queue the message.
    q.send(RoomMessageEventContent::text_plain("hello world").into()).await.unwrap();

    // Observe the local echo for the media.
    let (event_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.body, filename);

    // Observe the local echo for the message.
    let (text_txn, _send_handle) =
        assert_update!((global_watch, watch) => local echo { body = "hello world" });

    // The media gets uploaded.
    assert_update!((global_watch, watch) => uploaded { related_to = event_txn, mxc = mxc_uri!("mxc://sdk.rs/media") });

    // The media event gets updated with the final MXC IDs.
    assert_update!((global_watch, watch) => edit local echo { txn = event_txn });

    // This is the main thing we're testing: the media must be effectively sent
    // _before_ the text message, despite implementation details (the media is
    // sent over multiple send queue requests).

    assert_update!((global_watch, watch) => sent { txn = event_txn, event_id = event_id!("$media") });
    assert_update!((global_watch, watch) => sent { txn = text_txn, event_id = event_id!("$text") });

    // That's all, folks!
    assert!(watch.is_empty());

    // When reopening the send queue, everything has been sent or cancelled.
    let (local_echoes, _watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());
}

#[async_test]
async fn test_cancel_upload_before_active() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_room_state_encryption().plain().mount().await;

    mock.mock_room_send()
        .with_delay(Duration::from_secs(1))
        .ok(event_id!("$msg"))
        .mock_once()
        .mount()
        .await;

    // Send an event which sending will be "slow" (blocked by mutex).
    q.send(RoomMessageEventContent::text_plain("hey").into()).await.unwrap();
    let (msg_txn, _handle) = assert_update!((global_watch, watch) => local echo { body = "hey" });

    // Send the media.
    assert!(watch.is_empty());

    let (upload_handle, filename) = queue_attachment_with_thumbnail(&q).await;

    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);

    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.filename(), filename);

    // Abort the upload.
    abort_and_verify(
        &client,
        &mut global_watch,
        &mut watch,
        img_content,
        upload_handle,
        upload_txn,
    )
    .await;

    // Let the sending progress.
    assert!(watch.is_empty());
    sleep(Duration::from_secs(1)).await;

    // The text event is sent, at some point.
    assert_update!((global_watch, watch) => sent { txn = msg_txn, });

    // Wait a bit of time for things to settle.
    sleep(Duration::from_millis(500)).await;

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_cancel_upload_with_thumbnail_active() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$msg")).mock_once().mount().await;

    // Have the thumbnail upload take forever and time out, if continued. This
    // will be interrupted when aborting, so this will never have to complete.
    mock.mock_upload()
        .with_delay(Duration::from_secs(60))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());

    let (upload_handle, filename) = queue_attachment_with_thumbnail(&q).await;

    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.filename(), filename);

    // Let the upload request start.
    sleep(Duration::from_millis(500)).await;

    // Abort the upload.
    abort_and_verify(
        &client,
        &mut global_watch,
        &mut watch,
        img_content,
        upload_handle,
        upload_txn,
    )
    .await;

    // To prove we're not waiting for the upload to finish, send a message and
    // observe it's immediately sent.
    q.send(RoomMessageEventContent::text_plain("hi").into()).await.unwrap();
    let (msg_txn, _handle) = assert_update!((global_watch, watch) => local echo { body = "hi" });
    assert_update!((global_watch, watch) => sent { txn = msg_txn, });

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_cancel_upload_with_uploaded_thumbnail_and_file_active() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$msg")).mock_once().named("send event").mount().await;

    // Have the thumbnail upload finish early.
    mock.mock_upload()
        .ok(mxc_uri!("mxc://sdk.rs/thumbnail"))
        .mock_once()
        .named("thumbnail upload")
        .mount()
        .await;

    // Have the file upload take forever and time out, if continued. This will
    // be interrupted when aborting, so this will never have to complete.
    mock.mock_upload()
        .with_delay(Duration::from_secs(60))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .named("file upload")
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());

    let (upload_handle, filename) = queue_attachment_with_thumbnail(&q).await;

    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.filename(), filename);

    // The thumbnail uploads just fine.
    assert_update!((global_watch, watch) => uploaded { related_to = upload_txn, mxc = mxc_uri!("mxc://sdk.rs/thumbnail") });

    // Let the file upload request start.
    sleep(Duration::from_millis(500)).await;

    // Abort the upload.
    abort_and_verify(
        &client,
        &mut global_watch,
        &mut watch,
        img_content,
        upload_handle,
        upload_txn,
    )
    .await;

    // To prove we're not waiting for the upload to finish, send a message and
    // observe it's immediately sent.
    q.send(RoomMessageEventContent::text_plain("hi").into()).await.unwrap();
    let (msg_txn, _handle) = assert_update!((global_watch, watch) => local echo { body = "hi" });
    assert_update!((global_watch, watch) => sent { txn = msg_txn, });

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_cancel_upload_only_file_with_file_active() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$msg")).mock_once().named("send event").mount().await;

    // Have the file upload take forever and time out, if continued. This will
    // be interrupted when aborting, so this will never have to complete.
    mock.mock_upload()
        .with_delay(Duration::from_secs(60))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .named("file upload")
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());

    let (upload_handle, filename) = queue_attachment_no_thumbnail(&q).await;

    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(img_content) = content.msgtype);
    assert_eq!(img_content.filename(), filename);

    // Let the upload request start.
    sleep(Duration::from_millis(500)).await;

    // Abort the upload.
    let aborted = upload_handle.abort().await.unwrap();
    assert!(aborted, "upload must have been aborted");

    assert_update!((global_watch, watch) => cancelled { txn = upload_txn });

    // The event cache doesn't contain the medias anymore.
    client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: img_content.source, format: MediaFormat::File },
            true,
        )
        .await
        .unwrap_err();

    // To prove we're not waiting for the upload to finish, send a message and
    // observe it's immediately sent.
    q.send(RoomMessageEventContent::text_plain("hi").into()).await.unwrap();
    let (msg_txn, _handle) = assert_update!((global_watch, watch) => local echo { body = "hi" });
    assert_update!((global_watch, watch) => sent { txn = msg_txn, });

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_cancel_upload_while_sending_event() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;

    // File upload will succeed immediately.
    mock.mock_upload()
        .ok(mxc_uri!("mxc://sdk.rs/media"))
        .mock_once()
        .named("file upload")
        .mount()
        .await;

    // Sending of the media event will take 1 second, so we can abort it while
    // it's happening.
    mock.mock_room_send()
        .with_delay(Duration::from_secs(1))
        .ok(event_id!("$media"))
        .mock_once()
        .named("send event")
        .mock_once()
        .mount()
        .await;

    // A redaction will happen because the abort happens after the event is
    // getting sent.
    mock.mock_room_redact().ok(event_id!("$redaction")).mock_once().mount().await;

    // Send the media.
    assert!(watch.is_empty());

    let (upload_handle, filename) = queue_attachment_no_thumbnail(&q).await;

    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(local_content) = content.msgtype);
    assert_eq!(local_content.filename(), filename);

    assert_update!((global_watch, watch) => uploaded { related_to = upload_txn, mxc = mxc_uri!("mxc://sdk.rs/media") });

    let edit_msg = assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
    assert_let!(MessageType::Image(remote_content) = edit_msg.msgtype);
    assert_let!(MediaSource::Plain(new_uri) = &remote_content.source);
    assert_eq!(new_uri, "mxc://sdk.rs/media");

    // Let the upload request start.
    sleep(Duration::from_millis(250)).await;

    // Abort the upload.
    let aborted = upload_handle.abort().await.unwrap();
    assert!(aborted, "upload must have been aborted");

    // We get a local echo for the cancelled media event…
    assert_update!((global_watch, watch) => cancelled { txn = upload_txn });
    // …But the event is still sent, before getting redacted.
    assert_update!((global_watch, watch) => sent { txn = upload_txn, });

    // The event cache doesn't contain the media with the local URI.
    client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: local_content.source, format: MediaFormat::File },
            true,
        )
        .await
        .unwrap_err();

    // But it does contain the media with the remote URI, which hasn't been
    // removed from the remote server.
    client
        .media()
        .get_media_content(
            &MediaRequestParameters { source: remote_content.source, format: MediaFormat::File },
            true,
        )
        .await
        .unwrap();

    // Let things settle (and the redaction endpoint be called).
    sleep(Duration::from_secs(1)).await;

    // Trying to abort after it's been sent/redacted is a no-op
    let aborted = upload_handle.abort().await.unwrap();
    assert!(aborted.not());

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_update_caption_while_sending_media() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;

    // File upload will take a second.
    mock.mock_upload()
        .with_delay(Duration::from_secs(1))
        .ok(mxc_uri!("mxc://sdk.rs/media"))
        .mock_once()
        .named("file upload")
        .mount()
        .await;

    // Sending of the media event will succeed.
    mock.mock_room_send()
        .ok(event_id!("$media"))
        .mock_once()
        .named("send event")
        .mock_once()
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());

    let (upload_handle, filename) = queue_attachment_no_thumbnail(&q).await;

    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(local_content) = content.msgtype);
    assert_eq!(local_content.filename(), filename);

    // We can edit the caption while the file is being uploaded.
    let edited =
        upload_handle.edit_media_caption(Some("caption".to_owned()), None, None).await.unwrap();
    assert!(edited);

    {
        let new_content =
            assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
        assert_let!(MessageType::Image(image) = new_content.msgtype);
        assert_eq!(image.filename(), filename);
        assert_eq!(image.caption(), Some("caption"));
        assert!(image.formatted_caption().is_none());
    }

    // Then the media is uploaded.
    sleep(Duration::from_secs(1)).await;
    assert_update!((global_watch, watch) => uploaded { related_to = upload_txn, mxc = mxc_uri!("mxc://sdk.rs/media") });

    // Then the media event is updated with the MXC ID.
    {
        let edit_msg =
            assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
        assert_let!(MessageType::Image(image) = edit_msg.msgtype);
        assert_let!(MediaSource::Plain(new_uri) = &image.source);
        assert_eq!(new_uri, "mxc://sdk.rs/media");

        // Still has the new caption.
        assert_eq!(image.filename(), filename);
        assert_eq!(image.caption(), Some("caption"));
        assert!(image.formatted_caption().is_none());
    }

    // Then the event is sent.
    assert_update!((global_watch, watch) => sent { txn = upload_txn, });

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_update_caption_before_event_is_sent() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_room_state_encryption().plain().mount().await;

    // File upload will take a second.
    mock.mock_upload()
        .with_delay(Duration::from_secs(1))
        .ok(mxc_uri!("mxc://sdk.rs/media"))
        .mock_once()
        .named("file upload")
        .mount()
        .await;

    // Sending of the media event will succeed.
    let sent_body = Arc::new(std::sync::Mutex::new(None));
    let sent_body_clone = sent_body.clone();
    mock.mock_room_send()
        .respond_with(move |req: &Request| {
            *sent_body_clone.lock().unwrap() =
                Some(serde_json::from_slice::<serde_json::Value>(&req.body).unwrap());
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$media" }))
        })
        .mock_once()
        .named("send event")
        .mock_once()
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());

    let filename = "surprise.jpeg.exe";
    let config = AttachmentConfig::new().extra_content(Some(serde_json::Map::from_iter([(
        "com.example.key".to_owned(),
        json!("kept"),
    )])));
    let upload_handle = q
        .send_attachment(filename, mime::IMAGE_JPEG, b"hello world".to_vec(), config)
        .await
        .unwrap();

    // Let the upload request start.
    sleep(Duration::from_millis(300)).await;

    // Stop the send queue before upload is done. This will stall sending of the
    // media event.
    q.set_enabled(false);

    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(local_content) = content.msgtype);
    assert_eq!(local_content.filename(), filename);

    // Wait for the media to be uploaded.
    sleep(Duration::from_secs(1)).await;
    assert_update!((global_watch, watch) => uploaded { related_to = upload_txn, mxc = mxc_uri!("mxc://sdk.rs/media") });

    // The media event is updated with the remote MXC ID.
    let mxc = {
        let new_content =
            assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
        assert_let!(MessageType::Image(image) = new_content.msgtype);
        assert_eq!(image.filename(), filename);
        assert_eq!(image.caption(), None);
        assert!(image.formatted_caption().is_none());

        let mxc = as_variant!(image.source, MediaSource::Plain).unwrap();
        assert!(!mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");
        mxc
    };

    assert!(watch.is_empty());

    // We can edit the caption here.
    let edited =
        upload_handle.edit_media_caption(Some("caption".to_owned()), None, None).await.unwrap();
    assert!(edited);

    // The media event is updated with the captions.
    {
        let edit_msg =
            assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
        assert_let!(MessageType::Image(image) = edit_msg.msgtype);

        assert_eq!(image.filename(), filename);
        assert_eq!(image.caption(), Some("caption"));
        assert!(image.formatted_caption().is_none());

        // But kept the mxc.
        let new_mxc = as_variant!(image.source, MediaSource::Plain).unwrap();
        assert_eq!(new_mxc, mxc);
    }

    // Re-enable the send queue.
    q.set_enabled(true);

    // Then the event is sent.
    assert_update!((global_watch, watch) => sent { txn = upload_txn, });

    // With the new caption, and the extra content it was queued with.
    let sent_body = sent_body.lock().unwrap().take().unwrap();
    assert_eq!(sent_body["body"], "caption");
    assert_eq!(sent_body["com.example.key"], "kept");

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_add_mention_to_caption_before_media_sent() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;

    // File upload will take a second.
    mock.mock_upload()
        .with_delay(Duration::from_secs(1))
        .ok(mxc_uri!("mxc://sdk.rs/media"))
        .mock_once()
        .named("file upload")
        .mount()
        .await;

    // Sending of the media event will succeed.
    mock.mock_room_send()
        .ok(event_id!("$media"))
        .mock_once()
        .named("send event")
        .mock_once()
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());

    let (upload_handle, filename) = queue_attachment_no_thumbnail(&q).await;

    // Let the upload request start.
    sleep(Duration::from_millis(300)).await;

    // Stop the send queue before upload is done. This will stall sending of the
    // media event.
    q.set_enabled(false);

    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(local_content) = content.msgtype);
    assert_eq!(local_content.filename(), filename);

    // Wait for the media to be uploaded.
    sleep(Duration::from_secs(1)).await;
    assert_update!((global_watch, watch) => uploaded { related_to = upload_txn, mxc = mxc_uri!("mxc://sdk.rs/media") });

    // The media event is updated with the remote MXC ID.
    {
        let new_content =
            assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
        assert_let!(MessageType::Image(image) = new_content.msgtype);
        assert_eq!(image.filename(), filename);
        assert_eq!(image.caption(), None);
        assert!(image.formatted_caption().is_none());

        let mxc = as_variant!(image.source, MediaSource::Plain).unwrap();
        assert!(!mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");
    };

    assert!(watch.is_empty());

    // We can edit the caption here.
    let mentioned_user_id = owned_user_id!("@damir:rust.sdk");
    let mentions = Mentions::with_user_ids([mentioned_user_id.clone()]);
    let edited = upload_handle
        .edit_media_caption(Some("caption".to_owned()), None, Some(mentions))
        .await
        .unwrap();
    assert!(edited);

    // The media event is updated with the captions, including the mention.
    {
        let edit_msg =
            assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
        assert_let!(Some(mentions) = edit_msg.mentions);
        assert!(!mentions.room);
        assert_eq!(mentions.user_ids.into_iter().collect::<Vec<_>>(), vec![mentioned_user_id]);
    }

    // Re-enable the send queue.
    q.set_enabled(true);

    // Then the event is sent.
    assert_update!((global_watch, watch) => sent { txn = upload_txn, });

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_update_caption_while_sending_media_event() {
    let mock = MatrixMockServer::new().await;

    // Mark the room as joined.
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();

    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    // Prepare endpoints.
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;

    // File upload will resolve immediately.
    mock.mock_upload()
        .ok(mxc_uri!("mxc://sdk.rs/media"))
        .mock_once()
        .named("file upload")
        .mount()
        .await;

    // Sending of the media event will take one second.
    mock.mock_room_send()
        .with_delay(Duration::from_secs(1))
        .ok(event_id!("$1"))
        .mock_once()
        .named("send event")
        .mock_once()
        .mount()
        .await;

    // There will be an edit event sent too; this one doesn't need to wait.
    let sent_edit = Arc::new(std::sync::Mutex::new(None));
    let sent_edit_clone = sent_edit.clone();
    mock.mock_room_send()
        .respond_with(move |req: &Request| {
            *sent_edit_clone.lock().unwrap() =
                Some(serde_json::from_slice::<serde_json::Value>(&req.body).unwrap());
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$edit" }))
        })
        .mock_once()
        .named("edit event")
        .mock_once()
        .mount()
        .await;

    // The /event endpoint is used to retrieve the original event, during
    // creation of the edit event.
    mock.mock_room_event()
        .room(room_id)
        .ok(EventFactory::new()
            .image("surprise.jpeg.exe".to_owned(), owned_mxc_uri!("mxc://sdk.rs/media"))
            .event_id(event_id!("$1"))
            .sender(client.user_id().unwrap())
            .room(room_id)
            .into_event())
        .expect(1)
        .named("room_event")
        .mount()
        .await;

    // Send the media.
    assert!(watch.is_empty());

    let filename = "surprise.jpeg.exe";
    let config = AttachmentConfig::new().extra_content(Some(serde_json::Map::from_iter([(
        "com.example.key".to_owned(),
        json!("kept"),
    )])));
    let upload_handle = q
        .send_attachment(filename, mime::IMAGE_JPEG, b"hello world".to_vec(), config)
        .await
        .unwrap();

    // See local echo.
    let (upload_txn, _send_handle, content) =
        assert_update!((global_watch, watch) => local echo event);
    assert_let!(MessageType::Image(local_content) = content.msgtype);
    assert_eq!(local_content.filename(), filename);

    // Wait for the media to be uploaded.
    assert_update!((global_watch, watch) => uploaded { related_to = upload_txn, mxc = mxc_uri!("mxc://sdk.rs/media") });

    // The media event is updated with the remote MXC ID.
    let mxc = {
        let new_content =
            assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
        assert_let!(MessageType::Image(image) = new_content.msgtype);
        assert_eq!(image.filename(), filename);
        assert_eq!(image.caption(), None);
        assert!(image.formatted_caption().is_none());

        let mxc = as_variant!(image.source, MediaSource::Plain).unwrap();
        assert!(!mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");
        mxc
    };

    // We can edit the caption while the event is beint sent.
    let edited =
        upload_handle.edit_media_caption(Some("caption".to_owned()), None, None).await.unwrap();
    assert!(edited);

    // The media event is updated with the captions.
    {
        let edit_msg =
            assert_update!((global_watch, watch) => edit local echo { txn = upload_txn });
        assert_let!(MessageType::Image(image) = edit_msg.msgtype);

        assert_eq!(image.filename(), filename);
        assert_eq!(image.caption(), Some("caption"));
        assert!(image.formatted_caption().is_none());

        // But kept the mxc.
        let new_mxc = as_variant!(image.source, MediaSource::Plain).unwrap();
        assert_eq!(new_mxc, mxc);
    }

    // Then the event is sent.
    sleep(Duration::from_secs(1)).await;
    assert_update!((global_watch, watch) => sent { txn = upload_txn, });

    // Changed for Dirac: the edit is announced as a local echo first.
    assert_update!((global_watch, watch) => promoted edit);

    // Then the edit event is set, with another transaction id we don't know
    // about.
    assert_update!((global_watch, watch) => sent {});

    // The edit kept the custom field in its new content only, so it doesn't
    // notify again.
    let sent_edit = sent_edit.lock().unwrap().take().unwrap();
    assert_eq!(sent_edit["m.new_content"]["com.example.key"], "kept");
    assert!(sent_edit.get("com.example.key").is_none());

    // That's all, folks!
    assert!(watch.is_empty());
}

#[async_test]
async fn test_sending_reply_in_thread_auto_subscribe() {
    let server = MatrixMockServer::new().await;

    // Make sure to advertise support for thread subscriptions.
    server.mock_versions().with_thread_subscriptions().ok().mount().await;

    // Assuming a client that's interested in thread subscriptions,
    let client = server
        .client_builder()
        .no_server_versions()
        .on_builder(|builder| {
            builder.with_threading_support(ThreadingSupport::Enabled { with_subscriptions: true })
        })
        .build()
        .await;

    let mut thread_subscriber_updates =
        client.event_cache().unwrap().subscribe_thread_subscriber_updates();

    let room_id = room_id!("!a:b.c");
    let room = server.sync_joined_room(&client, room_id).await;

    server.mock_room_state_encryption().plain().mount().await;

    // When I send a message to a thread,
    let thread_root = event_id!("$thread");

    let mut content = RoomMessageEventContent::text_plain("hello world");
    content.relates_to =
        Some(Relation::Thread(Thread::plain(thread_root.to_owned(), thread_root.to_owned())));

    server.mock_room_send().ok(event_id!("$reply")).mock_once().mount().await;

    server
        .mock_room_put_thread_subscription()
        .match_room_id(room_id.to_owned())
        .match_thread_id(thread_root.to_owned())
        .ok()
        .mock_once()
        .mount()
        .await;

    let (_, mut stream) = room.send_queue().subscribe().await.unwrap();
    room.send_queue().send(content.into()).await.unwrap();

    // Let the send queue process the event.
    assert_let_timeout!(Ok(RoomSendQueueUpdate::NewLocalEvent(..)) = stream.recv());
    assert_let_timeout!(Ok(RoomSendQueueUpdate::SentEvent { .. }) = stream.recv());
    assert_let_timeout!(Ok(()) = thread_subscriber_updates.recv());

    // Check the endpoints have been correctly called.
    server.server().reset().await;
    // Changed for Dirac: each send asks whether the room is encrypted.
    server.mock_room_state_encryption().plain().mount().await;

    // Now, if I send a message in a thread I've already subscribed to, in
    // automatic mode, this promotes the subscription to manual.

    // Subscribed, automatically.
    server
        .mock_room_get_thread_subscription()
        .match_room_id(room_id.to_owned())
        .match_thread_id(thread_root.to_owned())
        .ok(true)
        .mount()
        .await;

    // I'll get one subscription.
    server
        .mock_room_put_thread_subscription()
        .match_room_id(room_id.to_owned())
        .match_thread_id(thread_root.to_owned())
        .ok()
        .mock_once()
        .mount()
        .await;

    server.mock_room_send().ok(event_id!("$reply")).mock_once().mount().await;

    let mut content = RoomMessageEventContent::text_plain("hello world");
    content.relates_to =
        Some(Relation::Thread(Thread::plain(thread_root.to_owned(), thread_root.to_owned())));
    room.send_queue().send(content.into()).await.unwrap();

    // Let the send queue process the event.
    assert_let_timeout!(Ok(RoomSendQueueUpdate::NewLocalEvent(..)) = stream.recv());
    assert_let_timeout!(Ok(RoomSendQueueUpdate::SentEvent { .. }) = stream.recv());
    assert_let_timeout!(Ok(()) = thread_subscriber_updates.recv());

    // Check the endpoints have been correctly called.
    server.server().reset().await;
    // Changed for Dirac: each send asks whether the room is encrypted.
    server.mock_room_state_encryption().plain().mount().await;

    // Subscribed, but manually.
    server
        .mock_room_get_thread_subscription()
        .match_room_id(room_id.to_owned())
        .match_thread_id(thread_root.to_owned())
        .ok(false)
        .mount()
        .await;

    // I'll get zero subscription.
    server.mock_room_put_thread_subscription().ok().expect(0).mount().await;

    server.mock_room_send().ok(event_id!("$reply")).mock_once().mount().await;

    let mut content = RoomMessageEventContent::text_plain("hello world");
    content.relates_to =
        Some(Relation::Thread(Thread::plain(thread_root.to_owned(), thread_root.to_owned())));
    room.send_queue().send(content.into()).await.unwrap();

    // Let the send queue process the event.
    assert_let_timeout!(Ok(RoomSendQueueUpdate::NewLocalEvent(..)) = stream.recv());
    assert_let_timeout!(Ok(RoomSendQueueUpdate::SentEvent { .. }) = stream.recv());
    assert_let_timeout!(Ok(()) = thread_subscriber_updates.recv());

    sleep(Duration::from_millis(100)).await;
}

#[async_test]
async fn test_sending_event_still_saves_sync_gap() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let room_id = room_id!("!a:b.c");

    let own_user_id = client.user_id().unwrap();
    let f = EventFactory::new().room(room_id).sender(own_user_id);

    let room = server.sync_joined_room(&client, room_id).await;

    server.mock_room_state_encryption().plain().mount().await;

    // The room receives one event from the sync. This is mandatory, otherwise
    // the event will not be inserted in the Event Cache by the Send Queue
    // (because the Event Cache is empty, see the documentation of
    // `RoomEventCacheInner::test_sending_event_still_saves_sync_gap`).
    server
        .mock_sync()
        .ok_and_run(&client, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("first!").event_id(event_id!("$first")))
                    .set_timeline_prev_batch("first_batch")
                    .set_timeline_limited(),
            );
        })
        .await;

    // Give time to the Event Cache to handle the sync.
    sleep(Duration::from_secs(1)).await;

    let (room_event_cache, _drop_handles) =
        client.event_cache().unwrap().room(room_id).await.unwrap();

    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();

    // Sanity check: there's no event in the room at start.
    assert_eq!(events.len(), 1);

    // Send a message in the room.
    let content = RoomMessageEventContent::text_plain("hello world");
    server.mock_room_send().ok(event_id!("$msg_now")).mock_once().mount().await;

    let send_queue = room.send_queue();

    // Wait for the send queue to send the message, and save it in the cache.
    send_queue.send(content.into()).await.unwrap();
    assert_let_timeout!(Ok(RoomEventCacheUpdate::UpdateTimelineEvents(up)) = stream.recv());
    assert_eq!(up.diffs.len(), 1);
    assert_let!(VectorDiff::Append { values } = &up.diffs[0]);
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].event_id().unwrap(), "$msg_now");

    // Now, assume that a /sync response comes with only this message as part of
    // the response, and with a previous gap.
    server
        .mock_sync()
        .ok_and_run(&client, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("hello world").event_id(event_id!("$msg_now")))
                    .set_timeline_prev_batch("prev_batch")
                    .set_timeline_limited(),
            );
        })
        .await;

    // After syncing, since a gap was saved, the cache should unload the chunk
    // and reload the latest one (that includes the remote-echo).
    assert_let_timeout!(Ok(RoomEventCacheUpdate::UpdateTimelineEvents(update)) = stream.recv());
    assert_eq!(update.diffs.len(), 2);
    assert_let!(VectorDiff::Clear = &update.diffs[0]);
    assert_let!(VectorDiff::Append { values } = &update.diffs[1]);
    assert_eq!(values[0].event_id().unwrap(), "$msg_now");

    // When paginating with this previous batch token, we should get new events
    // from this room.
    server
        .mock_room_messages()
        .match_from("prev_batch")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![f.text_msg("bye").event_id(event_id!("$past_msg"))]))
        .mock_once()
        .mount()
        .await;

    // Run a pagination; it should return the past message.
    let outcome = room_event_cache.pagination().run_backwards_once(42).await.unwrap();
    assert!(outcome.reached_start.not());

    // We should have received the past message.
    assert_let_timeout!(Ok(RoomEventCacheUpdate::UpdateTimelineEvents(update)) = stream.recv());
    assert_eq!(update.diffs.len(), 1);
    assert_let!(VectorDiff::Insert { index: 0, value: event } = &update.diffs[0]);
    assert_eq!(event.event_id().unwrap(), "$past_msg");

    assert!(stream.is_empty());
}

#[async_test]
async fn test_edit_with_attachment() {
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    let own_user_id = client.user_id().unwrap().to_owned();

    // The already-sent media event whose attachment is being replaced.
    let edited_event_id = event_id!("$edited");
    mock_edited_image_event(&mock, &own_user_id, edited_event_id).await;

    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$edit")).mock_once().mount().await;

    let allow_upload_lock = Arc::new(Mutex::new(()));
    let block_upload = allow_upload_lock.lock().await;
    mock_jpeg_upload(&mock, mxc_uri!("mxc://sdk.rs/media"), allow_upload_lock.clone())
        .mock_once()
        .mount()
        .await;

    // Queue the edit.
    let transaction_id = TransactionId::new();
    let config = AttachmentConfig::new()
        .txn_id(transaction_id.clone())
        .caption(Some(TextMessageEventContent::plain("new caption")));

    assert!(watch.is_empty());
    q.edit_with_attachment(
        edited_event_id,
        "surprise.jpeg",
        mime::IMAGE_JPEG,
        b"hello world".to_vec(),
        config,
    )
    .await
    .expect("queuing the attachment edit works");

    // The local echo is a replacement of the edited event, carrying the new
    // media (served from the local cache) in both the fallback content and
    // the canonical copy inside the relation.
    let (txn, send_handle, content) = assert_update!((global_watch, watch) => local echo event);
    assert_eq!(txn, transaction_id);

    assert_let!(Some(Relation::Replacement(replacement)) = &content.relates_to);
    assert_eq!(replacement.event_id, edited_event_id);
    assert_let!(MessageType::Image(new_image) = &replacement.new_content.msgtype);
    assert_eq!(new_image.caption(), Some("new caption"));
    assert_let!(MediaSource::Plain(mxc) = &new_image.source);
    assert!(mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");

    assert_let!(MessageType::Image(fallback_image) = &content.msgtype);
    assert_let!(MediaSource::Plain(mxc) = &fallback_image.source);
    assert!(mxc.to_string().starts_with("mxc://send-queue.localhost/"), "{mxc}");

    // The caption can still be changed through the handle while the upload is
    // pending; both copies follow.
    send_handle.edit_media_caption(Some("final caption".to_owned()), None, None).await.unwrap();

    let content = assert_update!((global_watch, watch) => edit local echo { txn = transaction_id });
    assert_let!(Some(Relation::Replacement(replacement)) = &content.relates_to);
    assert_let!(MessageType::Image(new_image) = &replacement.new_content.msgtype);
    assert_eq!(new_image.caption(), Some("final caption"));
    assert_let!(MessageType::Image(fallback_image) = &content.msgtype);
    assert_eq!(fallback_image.caption(), Some("* final caption"));

    // Let the upload finish.
    drop(block_upload);

    assert_update!((global_watch, watch) => uploaded {
        related_to = transaction_id,
        mxc = mxc_uri!("mxc://sdk.rs/media")
    });

    // Once the upload completes, the queued event is finalized: both copies now
    // point at the uploaded media, and keep the edited caption.
    let msg = assert_update!((global_watch, watch) => edit local echo { txn = transaction_id });

    assert_let!(Some(Relation::Replacement(replacement)) = &msg.relates_to);
    assert_eq!(replacement.event_id, edited_event_id);
    assert_let!(MessageType::Image(new_image) = &replacement.new_content.msgtype);
    assert_eq!(new_image.caption(), Some("final caption"));
    assert_let!(MediaSource::Plain(mxc) = &new_image.source);
    assert_eq!(*mxc, mxc_uri!("mxc://sdk.rs/media").to_owned());

    assert_let!(MessageType::Image(fallback_image) = &msg.msgtype);
    assert_let!(MediaSource::Plain(mxc) = &fallback_image.source);
    assert_eq!(*mxc, mxc_uri!("mxc://sdk.rs/media").to_owned());

    // And the edit is sent.
    assert_update!((global_watch, watch) => sent { txn = transaction_id, event_id = event_id!("$edit") });
    assert!(watch.is_empty());
}

#[async_test]
async fn test_edit_with_attachment_survives_restart() {
    let store = Arc::new(MemoryStore::new());
    let media_store = Arc::new(MemoryMediaStore::new());

    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let edited_event_id = event_id!("$edited");

    let client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .state_store(store.clone())
                    .media_store(media_store.clone()),
            )
        })
        .build()
        .await;

    let room = mock.sync_joined_room(&client, room_id).await;
    let own_user_id = client.user_id().unwrap().to_owned();

    // The already-sent media event whose attachment is being replaced.
    mock_edited_image_event(&mock, &own_user_id, edited_event_id).await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    // Disable the send queue, so the edit is queued but neither uploaded nor
    // sent before the client goes away.
    let q = client.send_queue();
    q.set_enabled(false).await;

    let transaction_id = TransactionId::new();
    room.send_queue()
        .edit_with_attachment(
            edited_event_id,
            "surprise.jpeg",
            mime::IMAGE_JPEG,
            b"hello world".to_vec(),
            AttachmentConfig::new().txn_id(transaction_id.clone()),
        )
        .await
        .expect("queuing the attachment edit works");

    sleep(Duration::from_millis(300)).await;

    // Nothing has been uploaded nor sent: the mocks above are the only ones
    // mounted.
    mock.verify_and_reset().await;

    {
        // Kill the client, let it close background tasks.
        drop(q);
        drop(room);
        drop(client);
        sleep(Duration::from_secs(1)).await;
    }

    // The upload and the edit are performed by the new client, from the
    // persisted requests and the media that's still in the shared media
    // store.
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://sdk.rs/media"))
        .mock_once()
        .mount()
        .await;
    mock.mock_room_send().ok(event_id!("$edit")).mock_once().mount().await;

    let new_client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .state_store(store)
                    .media_store(media_store),
            )
        })
        .build()
        .await;

    new_client.send_queue().respawn_tasks_for_rooms_with_unsent_requests().await;

    sleep(Duration::from_secs(1)).await;

    // The sent event is the replacement, carrying the uploaded media in both
    // the fallback content and the canonical copy inside the relation.
    let requests = mock.server().received_requests().await.unwrap();
    let sent = requests
        .iter()
        .rfind(|req| req.url.path().contains("/send/"))
        .expect("the edit must have been sent");
    let body: serde_json::Value = sent.body_json().unwrap();

    assert_eq!(body["m.relates_to"]["rel_type"], "m.replace");
    assert_eq!(body["m.relates_to"]["event_id"], "$edited");
    assert_eq!(body["url"], "mxc://sdk.rs/media");
    assert_eq!(body["m.new_content"]["url"], "mxc://sdk.rs/media");

    // The upload and the send both happened (asserted by the mocks'
    // expectations).
    mock.verify_and_reset().await;
}

#[async_test]
async fn test_edit_with_attachment_rejects_someone_elses_message() {
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    let edited_event_id = event_id!("$edited");
    let f = EventFactory::new();
    mock.mock_room_event()
        .match_event_id()
        .ok(f.text_msg("not mine").sender(User::Alice).event_id(edited_event_id).into())
        .mock_once()
        .mount()
        .await;

    assert_matches!(
        room.send_queue()
            .edit_with_attachment(
                edited_event_id,
                "surprise.jpeg",
                mime::IMAGE_JPEG,
                b"hello world".to_vec(),
                AttachmentConfig::new(),
            )
            .await,
        Err(RoomSendQueueError::Edit(_))
    );
}

#[async_test]
async fn test_cant_edit_attachment_in_non_joined_room() {
    let mock = MatrixMockServer::new().await;

    // When I've left a room,
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_room(&client, LeftRoomBuilder::new(room_id)).await;

    // I can't edit an attachment in it with the send queue.
    assert_matches!(
        room.send_queue()
            .edit_with_attachment(
                event_id!("$edited"),
                "surprise.jpeg",
                mime::IMAGE_JPEG,
                b"hello world".to_vec(),
                AttachmentConfig::new(),
            )
            .await,
        Err(RoomSendQueueError::RoomNotJoined)
    );
}

/// Where a client stopped after an attachment's upload was sent.
#[derive(Clone, Copy, PartialEq)]
enum StoppedBefore {
    /// After readying the event's dependent request, before removing the
    /// upload's request.
    UploadRemoved,
    /// After removing the upload's request, before promoting the event.
    Promotion,
    /// After saving the event's request, before removing its dependent
    /// request.
    DependentRemoved,
}

/// Queues an attachment while the send queue is disabled, then leaves the
/// store as a client stopping at `stopped` would.
///
/// A new client on the same store must send the event exactly once, leave
/// nothing queued, and send what is queued after it.
async fn check_attachment_promotion_after_restart(
    store: Arc<DynStateStore>,
    stopped: StoppedBefore,
) {
    let media_store = Arc::new(MemoryMediaStore::new());
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");

    let client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .state_store(store.clone())
                    .media_store(media_store.clone()),
            )
        })
        .build()
        .await;

    let room = mock.sync_joined_room(&client, room_id).await;
    client.send_queue().set_enabled(false).await;

    let event_txn = TransactionId::new();
    room.send_queue()
        .send_attachment(
            "surprise.jpeg",
            mime::IMAGE_JPEG,
            b"hello world".to_vec(),
            AttachmentConfig::new().txn_id(event_txn.clone()),
        )
        .await
        .unwrap();

    // The upload is the only request; the event depends on it.
    let requests = store.load_send_queue_requests(room_id).await.unwrap();
    assert_eq!(requests.len(), 1);
    let upload_txn = requests[0].transaction_id.clone();
    let dependents = store.load_dependent_queued_requests(room_id).await.unwrap();
    assert_eq!(dependents.len(), 1);
    assert_eq!(*dependents[0].own_transaction_id, *event_txn);

    {
        // Kill the client, let it close background tasks, so that nothing but
        // this test changes the store from here on.
        drop(room);
        drop(client);
        sleep(Duration::from_millis(300)).await;
    }

    // The upload finished, as `mark_as_sent` records it.
    let uploaded = owned_mxc_uri!("mxc://sdk.rs/uploaded");
    store
        .mark_dependent_queued_requests_as_ready(
            room_id,
            &upload_txn,
            SentRequestKey::Media(SentMediaInfo {
                file: MediaSource::Plain(uploaded.clone()),
                thumbnail: None,
                #[cfg(feature = "unstable-msc4274")]
                accumulated: Vec::new(),
            }),
        )
        .await
        .unwrap();
    if stopped != StoppedBefore::UploadRemoved {
        assert!(store.remove_send_queue_request(room_id, &upload_txn).await.unwrap());
    }

    if stopped == StoppedBefore::DependentRemoved {
        // The event's request was saved, its dependent request not removed.
        let content = SerializableEventContent::new(&AnyMessageLikeEventContent::RoomMessage(
            RoomMessageEventContent::new(MessageType::Image(ImageMessageEventContent::plain(
                "surprise.jpeg".to_owned(),
                uploaded.clone(),
            ))),
        ))
        .unwrap();
        store
            .save_send_queue_request(
                room_id,
                event_txn.clone(),
                MilliSecondsSinceUnixEpoch::now(),
                content.into(),
                0,
            )
            .await
            .unwrap();
    }

    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$media")).mock_once().mount().await;

    let new_client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .state_store(store.clone())
                    .media_store(media_store),
            )
        })
        .build()
        .await;

    // Nothing but the room's state knows about the room: it's not synced yet,
    // so it must come from the queue's store.
    new_client.send_queue().respawn_tasks_for_rooms_with_unsent_requests().await;
    sleep(Duration::from_secs(1)).await;

    // The event was sent once, with the uploaded file, and nothing is left.
    let sends: Vec<_> = mock
        .server()
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path().contains("/send/"))
        .collect();
    assert_eq!(sends.len(), 1);
    assert!(sends[0].url.path().ends_with(event_txn.as_str()));
    let body: serde_json::Value = sends[0].body_json().unwrap();
    assert_eq!(body["url"], uploaded.as_str());

    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_rooms_with_unsent_requests().await.unwrap().is_empty());

    // What is queued after it goes out.
    mock.mock_room_send().ok(event_id!("$text")).mock_once().mount().await;
    let room = new_client.get_room(room_id).expect("the room is in the store");
    room.send_queue().send(RoomMessageEventContent::text_plain("after").into()).await.unwrap();
    sleep(Duration::from_secs(1)).await;
    let sends = mock
        .server()
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path().contains("/send/"))
        .count();
    assert_eq!(sends, 2);
    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
}

#[async_test]
async fn test_attachment_sent_before_restart_with_its_upload_in_memory() {
    let store = MemoryStore::new().into_state_store();
    check_attachment_promotion_after_restart(store, StoppedBefore::UploadRemoved).await;
}

#[cfg(feature = "sqlite")]
#[async_test]
async fn test_attachment_sent_before_restart_with_its_upload_in_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let store = matrix_sdk_sqlite::SqliteStateStore::open(dir.path(), None)
        .await
        .unwrap()
        .into_state_store();
    check_attachment_promotion_after_restart(store, StoppedBefore::UploadRemoved).await;
}

#[async_test]
async fn test_attachment_promoted_after_restart_in_memory() {
    let store = MemoryStore::new().into_state_store();
    check_attachment_promotion_after_restart(store, StoppedBefore::Promotion).await;
}

#[async_test]
async fn test_attachment_promoted_once_after_restart_in_memory() {
    let store = MemoryStore::new().into_state_store();
    check_attachment_promotion_after_restart(store, StoppedBefore::DependentRemoved).await;
}

#[cfg(feature = "sqlite")]
#[async_test]
async fn test_attachment_promoted_after_restart_in_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let store = matrix_sdk_sqlite::SqliteStateStore::open(dir.path(), None)
        .await
        .unwrap()
        .into_state_store();
    check_attachment_promotion_after_restart(store, StoppedBefore::Promotion).await;
}

#[cfg(feature = "sqlite")]
#[async_test]
async fn test_attachment_promoted_once_after_restart_in_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let store = matrix_sdk_sqlite::SqliteStateStore::open(dir.path(), None)
        .await
        .unwrap()
        .into_state_store();
    check_attachment_promotion_after_restart(store, StoppedBefore::DependentRemoved).await;
}

/// Added for Dirac: a client on these stores.
async fn client_on(
    mock: &MatrixMockServer,
    store: &Arc<DynStateStore>,
    media_store: &Arc<MemoryMediaStore>,
) -> Client {
    mock.client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .state_store(store.clone())
                    .media_store(media_store.clone()),
            )
        })
        .build()
        .await
}

/// Added for Dirac: the transaction IDs and contents of the events sent.
async fn events_sent(mock: &MatrixMockServer) -> Vec<(String, serde_json::Value)> {
    let requests = mock.server().received_requests().await.unwrap();
    requests
        .iter()
        .filter(|request| request.url.path().contains("/send/"))
        .map(|request| {
            let txn = request.url.path_segments().unwrap().next_back().unwrap();
            (txn.to_owned(), request.body_json().unwrap())
        })
        .collect()
}

/// Added for Dirac: starts the queue, and expects it to send nothing and to
/// keep one message, given up on. Returns its echo.
async fn check_kept_as_given_up(mock: &MatrixMockServer, client: &Client) -> LocalEcho {
    client.send_queue().set_enabled(true).await;
    client.send_queue().respawn_tasks_for_rooms_with_unsent_requests().await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(events_sent(mock).await, [], "sent by itself");
    let mut echoes = client.send_queue().local_echoes().await.unwrap();
    let mut echoes = echoes.pop_first().unwrap().1;
    assert_eq!(echoes.len(), 1);
    let echo = echoes.remove(0);
    assert_let!(LocalEchoContent::Event { send_error: Some(error), .. } = &echo.content);
    assert_matches!(error, QueueWedgeError::GenericApiError { msg } if msg == GIVEN_UP);
    echo
}

/// Added for Dirac: how a message that was given up on goes again.
#[derive(Clone, Copy, PartialEq)]
enum SentAgainBy {
    Retry,
    Edit,
}

/// Added for Dirac: a message that was edited while it was being sent, when
/// the client stopped, is given up on. It stays so, also over a restart, and
/// once the user sends it again it goes as last edited, then the edit: the
/// first attempt may have arrived.
async fn check_given_up_with_a_waiting_edit(store: Arc<DynStateStore>, by: SentAgainBy) {
    let media_store = Arc::new(MemoryMediaStore::new());
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = client_on(&mock, &store, &media_store).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    let original = EventFactory::new()
        .text_msg("first")
        .event_id(event_id!("$first"))
        .sender(client.user_id().unwrap())
        .room(room_id)
        .into_event();
    mock.mock_room_event().ok(original).mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$first")).mount().await;

    client.send_queue().set_enabled(false).await;
    let message = RoomMessageEventContent::text_plain("first");
    let handle = room.send_queue().send(message.into()).await.unwrap();
    let txn = store.load_send_queue_requests(room_id).await.unwrap()[0].transaction_id.clone();
    let edited = |body: &str| {
        AnyMessageLikeEventContent::RoomMessage(RoomMessageEventContent::text_plain(body))
    };
    store
        .save_dependent_queued_request(
            room_id,
            &txn,
            ChildTransactionId::new(),
            MilliSecondsSinceUnixEpoch::now(),
            DependentQueuedRequestKind::EditEvent {
                new_content: SerializableEventContent::new(&edited("second")).unwrap(),
                extra_content: None,
            },
        )
        .await
        .unwrap();
    assert!(handle.give_up().await.unwrap());
    check_kept_as_given_up(&mock, &client).await;
    drop((handle, room, client));
    sleep(Duration::from_millis(300)).await;

    let client = client_on(&mock, &store, &media_store).await;
    let echo = check_kept_as_given_up(&mock, &client).await;
    assert_let!(LocalEchoContent::Event { serialized_event, send_handle, .. } = echo.content);
    assert_let!(
        AnyMessageLikeEventContent::RoomMessage(shown) = serialized_event.deserialize().unwrap()
    );
    assert_eq!(shown.body(), "second");
    let last = match by {
        SentAgainBy::Retry => {
            send_handle.unwedge().await.unwrap();
            "second"
        }
        SentAgainBy::Edit => {
            assert!(send_handle.edit(edited("third")).await.unwrap());
            "third"
        }
    };
    sleep(Duration::from_secs(1)).await;
    let sent = events_sent(&mock).await;
    assert_eq!(sent.len(), 2);
    assert_eq!((sent[0].0.as_str(), &sent[0].1["body"]), (txn.as_str(), &json!(last)));
    assert_eq!(sent[1].1["m.relates_to"]["event_id"], "$first");
    assert_eq!(sent[1].1["m.new_content"]["body"], last);
    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
}

/// Added for Dirac: an attachment whose upload had just ended when the client
/// stopped is given up on. It stays so, also over a restart, and goes with the
/// uploaded file once it is retried.
async fn check_given_up_after_its_upload(store: Arc<DynStateStore>, stopped: StoppedBefore) {
    let media_store = Arc::new(MemoryMediaStore::new());
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = client_on(&mock, &store, &media_store).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$media")).mount().await;

    client.send_queue().set_enabled(false).await;
    let config = AttachmentConfig::new();
    let file = b"hello world".to_vec();
    let handle =
        room.send_queue().send_attachment("old.txt", mime::TEXT_PLAIN, file, config).await.unwrap();
    let upload = store.load_send_queue_requests(room_id).await.unwrap()[0].transaction_id.clone();
    let queued = store.load_dependent_queued_requests(room_id).await.unwrap().remove(0);
    sleep(Duration::from_millis(100)).await;
    let ended = SentMediaInfo {
        file: MediaSource::Plain(owned_mxc_uri!("mxc://sdk.rs/uploaded")),
        thumbnail: None,
        #[cfg(feature = "unstable-msc4274")]
        accumulated: Vec::new(),
    };
    store
        .mark_dependent_queued_requests_as_ready(room_id, &upload, SentRequestKey::Media(ended))
        .await
        .unwrap();
    if stopped != StoppedBefore::UploadRemoved {
        assert!(store.remove_send_queue_request(room_id, &upload).await.unwrap());
    }

    assert!(handle.give_up().await.unwrap());
    // Still as old as the attachment, now that it is a request of its own.
    let requests = store.load_send_queue_requests(room_id).await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(*requests[0].transaction_id, *queued.own_transaction_id);
    assert_eq!(requests[0].created_at, queued.created_at);
    check_kept_as_given_up(&mock, &client).await;
    drop((handle, room, client));
    sleep(Duration::from_millis(300)).await;

    let client = client_on(&mock, &store, &media_store).await;
    let echo = check_kept_as_given_up(&mock, &client).await;
    assert_let!(LocalEchoContent::Event { send_handle, .. } = echo.content);
    send_handle.unwedge().await.unwrap();
    sleep(Duration::from_secs(1)).await;
    let sent = events_sent(&mock).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, queued.own_transaction_id.as_str());
    assert_eq!(sent[0].1["url"], "mxc://sdk.rs/uploaded");
    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
}

#[async_test]
async fn test_given_up_with_a_waiting_edit_in_memory() {
    for by in [SentAgainBy::Retry, SentAgainBy::Edit] {
        let store = MemoryStore::new().into_state_store();
        check_given_up_with_a_waiting_edit(store, by).await;
    }
}

#[cfg(feature = "sqlite")]
#[async_test]
async fn test_given_up_with_a_waiting_edit_in_sqlite() {
    for by in [SentAgainBy::Retry, SentAgainBy::Edit] {
        let dir = tempfile::tempdir().unwrap();
        let store = matrix_sdk_sqlite::SqliteStateStore::open(dir.path(), None).await.unwrap();
        check_given_up_with_a_waiting_edit(store.into_state_store(), by).await;
    }
}

#[async_test]
async fn test_given_up_after_its_upload_in_memory() {
    for stopped in [StoppedBefore::UploadRemoved, StoppedBefore::Promotion] {
        let store = MemoryStore::new().into_state_store();
        check_given_up_after_its_upload(store, stopped).await;
    }
}

#[cfg(feature = "sqlite")]
#[async_test]
async fn test_given_up_after_its_upload_in_sqlite() {
    for stopped in [StoppedBefore::UploadRemoved, StoppedBefore::Promotion] {
        let dir = tempfile::tempdir().unwrap();
        let store = matrix_sdk_sqlite::SqliteStateStore::open(dir.path(), None).await.unwrap();
        check_given_up_after_its_upload(store.into_state_store(), stopped).await;
    }
}

/// Added for Dirac: an edit that waited for its message is not lost when the
/// homeserver cannot give the sent message back at that moment. It goes once
/// the queue is started again; nothing else waits for it.
#[async_test]
async fn test_a_waiting_edit_outlives_a_failure_to_get_its_message() {
    let store = MemoryStore::new().into_state_store();
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = client_on(&mock, &store, &Arc::new(MemoryMediaStore::new())).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$first")).mount().await;
    let failing = mock.mock_room_event().error500().mount_as_scoped().await;

    client.send_queue().set_enabled(false).await;
    let queue = room.send_queue();
    let text = RoomMessageEventContent::text_plain;
    // From an earlier run, in which it may have left.
    let txn = TransactionId::new();
    store
        .save_send_queue_request(
            room_id,
            txn.clone(),
            MilliSecondsSinceUnixEpoch::now(),
            SerializableEventContent::new(&text("first").into()).unwrap().into(),
            0,
        )
        .await
        .unwrap();
    store
        .save_dependent_queued_request(
            room_id,
            &txn,
            ChildTransactionId::new(),
            MilliSecondsSinceUnixEpoch::now(),
            DependentQueuedRequestKind::EditEvent {
                new_content: SerializableEventContent::new(&text("second").into()).unwrap(),
                extra_content: None,
            },
        )
        .await
        .unwrap();
    queue.send(text("next").into()).await.unwrap();
    client.send_queue().set_enabled(true).await;
    sleep(Duration::from_millis(500)).await;
    let bodies = async || {
        let sent = events_sent(&mock).await;
        sent.iter().map(|(_, content)| content["body"].clone()).collect::<Vec<_>>()
    };
    assert_eq!(bodies().await, ["second", "next"]);
    assert_eq!(store.load_dependent_queued_requests(room_id).await.unwrap().len(), 1);
    assert!(queue.needs_restart());

    drop(failing);
    let original = EventFactory::new()
        .text_msg("first")
        .event_id(event_id!("$first"))
        .sender(client.user_id().unwrap())
        .room(room_id)
        .into_event();
    mock.mock_room_event().ok(original).mount().await;
    queue.set_enabled(true);
    sleep(Duration::from_millis(500)).await;
    assert_eq!(bodies().await, ["second", "next", "* second"]);
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    assert!(!queue.needs_restart());
}

#[async_test]
async fn test_clear_in_the_middle_of_an_upload() {
    let store = Arc::new(MemoryStore::new());
    let media_store = Arc::new(MemoryMediaStore::new());
    let mock = MatrixMockServer::new().await;

    let room_id = room_id!("!a:b.c");
    let other_room_id = room_id!("!d:e.f");
    let client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .state_store(store.clone())
                    .media_store(media_store.clone()),
            )
        })
        .build()
        .await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.sync_joined_room(&client, other_room_id).await;

    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    // Nothing is sent after the queue was cleared.
    mock.mock_room_send().ok(event_id!("$msg")).expect(0).mount().await;
    // The upload hangs until it's cancelled.
    mock.mock_upload()
        .with_delay(Duration::from_secs(60))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount()
        .await;

    // An attachment, with a thumbnail, that starts uploading.
    let q = room.send_queue();
    let (_watch_echoes, mut watch) = q.subscribe().await.unwrap();
    queue_attachment_with_thumbnail(&q).await;
    sleep(Duration::from_millis(300)).await;
    let uploads = mock
        .server()
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path().ends_with("/media/v3/upload"))
        .count();
    assert_eq!(uploads, 1);
    assert!(!store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    assert!(!store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());

    // A file whose request was never saved: the client stopped between the
    // two.
    let stranded = MediaRequestParameters {
        source: MediaSource::Plain(owned_mxc_uri!("mxc://send-queue.localhost/stranded")),
        format: MediaFormat::File,
    };
    media_store
        .add_media_content(&stranded, b"stranded".to_vec(), IgnoreMediaRetentionPolicy::Yes)
        .await
        .unwrap();

    // In another room, an event waits whose file was uploaded already, and
    // whose copy is in the media store.
    let uploaded = owned_mxc_uri!("mxc://sdk.rs/uploaded");
    let uploaded_copy = MediaRequestParameters {
        source: MediaSource::Plain(uploaded.clone()),
        format: MediaFormat::File,
    };
    media_store
        .add_media_content(&uploaded_copy, b"uploaded".to_vec(), IgnoreMediaRetentionPolicy::No)
        .await
        .unwrap();
    let content = SerializableEventContent::new(&AnyMessageLikeEventContent::RoomMessage(
        RoomMessageEventContent::new(MessageType::Image(ImageMessageEventContent::plain(
            "uploaded.jpeg".to_owned(),
            uploaded,
        ))),
    ))
    .unwrap();
    store
        .save_send_queue_request(
            other_room_id,
            TransactionId::new(),
            MilliSecondsSinceUnixEpoch::now(),
            content.into(),
            0,
        )
        .await
        .unwrap();

    // A file that's merely cached stays.
    let cached = MediaRequestParameters {
        source: MediaSource::Plain(owned_mxc_uri!("mxc://sdk.rs/cached")),
        format: MediaFormat::File,
    };
    media_store
        .add_media_content(&cached, b"cached".to_vec(), IgnoreMediaRetentionPolicy::No)
        .await
        .unwrap();

    // Requests, dependent requests: the upload, the file after the thumbnail,
    // the event, and the other room's event.
    assert_eq!(client.send_queue().clear().await.unwrap(), 4);

    assert!(!client.send_queue().is_enabled());
    assert!(!q.is_enabled());
    for room_id in [room_id, other_room_id] {
        assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
        assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    }
    assert!(store.load_rooms_with_unsent_requests().await.unwrap().is_empty());

    // No queued file is left, and the cache is untouched.
    let media = client.media_store().lock().await.unwrap();
    assert!(media.get_media_content(&stranded).await.unwrap().is_none());
    assert!(media.get_media_content(&uploaded_copy).await.unwrap().is_none());
    assert!(media.get_media_content(&cached).await.unwrap().is_some());
    drop(media);

    // The cancelled upload doesn't bring anything back.
    sleep(Duration::from_millis(500)).await;
    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    while let Ok(update) = watch.try_recv() {
        assert!(
            !matches!(update, RoomSendQueueUpdate::SentEvent { .. }),
            "nothing is sent: {update:?}"
        );
    }
    mock.verify_and_reset().await;
}

/// A media store that fails to delete one file.
#[derive(Debug)]
struct FailingToRemove {
    inner: MemoryMediaStore,
    uri: ruma::OwnedMxcUri,
}

#[cfg_attr(target_family = "wasm", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait::async_trait)]
impl matrix_sdk_base::media::store::MediaStore for FailingToRemove {
    type Error = matrix_sdk_base::media::store::MediaStoreError;

    async fn try_take_leased_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> Result<Option<u64>, Self::Error> {
        self.inner.try_take_leased_lock(lease_duration_ms, key, holder).await
    }

    async fn add_media_content(
        &self,
        request: &MediaRequestParameters,
        content: Vec<u8>,
        ignore_policy: IgnoreMediaRetentionPolicy,
    ) -> Result<(), Self::Error> {
        self.inner.add_media_content(request, content, ignore_policy).await
    }

    async fn replace_media_key(
        &self,
        from: &MediaRequestParameters,
        to: &MediaRequestParameters,
    ) -> Result<(), Self::Error> {
        self.inner.replace_media_key(from, to).await
    }

    async fn get_media_content(
        &self,
        request: &MediaRequestParameters,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        self.inner.get_media_content(request).await
    }

    async fn remove_media_content(
        &self,
        request: &MediaRequestParameters,
    ) -> Result<(), Self::Error> {
        self.inner.remove_media_content(request).await
    }

    async fn remove_media_content_for_uri(&self, uri: &MxcUri) -> Result<(), Self::Error> {
        if *uri == *self.uri {
            return Err(Self::Error::InvalidData { details: "can't delete it".to_owned() });
        }
        self.inner.remove_media_content_for_uri(uri).await
    }

    async fn remove_pinned_media_content(&self) -> Result<(), Self::Error> {
        self.inner.remove_pinned_media_content().await
    }

    async fn remove_unpinned_media_content(&self) -> Result<(), Self::Error> {
        self.inner.remove_unpinned_media_content().await
    }

    async fn add_media_owner(
        &self,
        uri: &ruma::MxcUri,
        room_id: &ruma::RoomId,
        event_id: Option<&ruma::EventId>,
    ) -> Result<(), Self::Error> {
        self.inner.add_media_owner(uri, room_id, event_id).await
    }

    async fn remove_media_content_owned_by(
        &self,
        room_id: &ruma::RoomId,
        event_id: Option<&ruma::EventId>,
    ) -> Result<(), Self::Error> {
        self.inner.remove_media_content_owned_by(room_id, event_id).await
    }

    async fn set_media_retention_policy(
        &self,
        policy: matrix_sdk_base::media::store::MediaRetentionPolicy,
    ) -> Result<(), Self::Error> {
        self.inner.set_media_retention_policy(policy).await
    }

    fn media_retention_policy(&self) -> matrix_sdk_base::media::store::MediaRetentionPolicy {
        self.inner.media_retention_policy()
    }

    async fn set_ignore_media_retention_policy(
        &self,
        request: &MediaRequestParameters,
        ignore_policy: IgnoreMediaRetentionPolicy,
    ) -> Result<(), Self::Error> {
        self.inner.set_ignore_media_retention_policy(request, ignore_policy).await
    }

    async fn clean(&self) -> Result<(), Self::Error> {
        self.inner.clean().await
    }

    async fn close(&self) -> Result<(), Self::Error> {
        self.inner.close().await
    }

    async fn reopen(&self) -> Result<(), Self::Error> {
        self.inner.reopen().await
    }

    async fn optimize(&self) -> Result<(), Self::Error> {
        self.inner.optimize().await
    }

    async fn get_size(&self) -> Result<Option<usize>, Self::Error> {
        self.inner.get_size().await
    }

    async fn media_sizes(
        &self,
        uris: &[ruma::OwnedMxcUri],
    ) -> Result<std::collections::BTreeMap<ruma::OwnedMxcUri, u64>, Self::Error> {
        self.inner.media_sizes(uris).await
    }
}

/// A client stopped after an upload was done and its file renamed, before the
/// event was queued: only the event's dependent request names the file now,
/// which the retention policy no longer keeps. Clearing the queue deletes it,
/// and a file that can't be deleted doesn't stop the rest.
#[async_test]
async fn test_clear_removes_the_files_a_dependent_request_names() {
    let store = MemoryStore::new().into_state_store();
    let broken = owned_mxc_uri!("mxc://sdk.rs/broken");
    let media_store =
        Arc::new(FailingToRemove { inner: MemoryMediaStore::new(), uri: broken.clone() });
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");

    let client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .state_store(store.clone())
                    .media_store(media_store.clone()),
            )
        })
        .build()
        .await;
    let room = mock.sync_joined_room(&client, room_id).await;
    client.send_queue().set_enabled(false).await;

    room.send_queue()
        .send_attachment(
            "surprise.jpeg",
            mime::IMAGE_JPEG,
            b"hello world".to_vec(),
            AttachmentConfig::new(),
        )
        .await
        .unwrap();
    let requests = store.load_send_queue_requests(room_id).await.unwrap();
    assert_eq!(requests.len(), 1);
    let upload_txn = requests[0].transaction_id.clone();
    let dependents = store.load_dependent_queued_requests(room_id).await.unwrap();
    assert_eq!(dependents.len(), 1);
    assert_let!(DependentQueuedRequestKind::FinishUpload { local_echo, .. } = &dependents[0].kind);
    assert_let!(MessageType::Image(image) = &local_echo.msgtype);
    let local = MediaRequestParameters { source: image.source.clone(), format: MediaFormat::File };

    // The upload was sent, as `mark_as_sent` and the promotion record it, up
    // to renaming the file.
    let uploaded = owned_mxc_uri!("mxc://sdk.rs/uploaded");
    let renamed = MediaRequestParameters {
        source: MediaSource::Plain(uploaded.clone()),
        format: MediaFormat::File,
    };
    store
        .mark_dependent_queued_requests_as_ready(
            room_id,
            &upload_txn,
            SentRequestKey::Media(SentMediaInfo {
                file: MediaSource::Plain(uploaded),
                thumbnail: None,
                #[cfg(feature = "unstable-msc4274")]
                accumulated: Vec::new(),
            }),
        )
        .await
        .unwrap();
    assert!(store.remove_send_queue_request(room_id, &upload_txn).await.unwrap());
    media_store
        .set_ignore_media_retention_policy(&local, IgnoreMediaRetentionPolicy::No)
        .await
        .unwrap();
    media_store.replace_media_key(&local, &renamed).await.unwrap();
    assert!(media_store.get_media_content(&renamed).await.unwrap().is_some());

    // Two events wait, whose files were uploaded already: the first file
    // can't be deleted.
    let mut kept = Vec::new();
    for (uri, name) in
        [(broken, "broken.jpeg"), (owned_mxc_uri!("mxc://sdk.rs/later"), "later.jpeg")]
    {
        let copy = MediaRequestParameters {
            source: MediaSource::Plain(uri.clone()),
            format: MediaFormat::File,
        };
        media_store
            .add_media_content(&copy, name.as_bytes().to_vec(), IgnoreMediaRetentionPolicy::No)
            .await
            .unwrap();
        let content = SerializableEventContent::new(&AnyMessageLikeEventContent::RoomMessage(
            RoomMessageEventContent::new(MessageType::Image(ImageMessageEventContent::plain(
                name.to_owned(),
                uri,
            ))),
        ))
        .unwrap();
        store
            .save_send_queue_request(
                room_id,
                TransactionId::new(),
                MilliSecondsSinceUnixEpoch::now(),
                content.into(),
                0,
            )
            .await
            .unwrap();
        kept.push(copy);
    }

    // A file whose request was never saved.
    let stranded = MediaRequestParameters {
        source: MediaSource::Plain(owned_mxc_uri!("mxc://send-queue.localhost/stranded")),
        format: MediaFormat::File,
    };
    media_store
        .add_media_content(&stranded, b"stranded".to_vec(), IgnoreMediaRetentionPolicy::Yes)
        .await
        .unwrap();

    // The failure is reported, after everything else is deleted.
    client.send_queue().clear().await.unwrap_err();

    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_rooms_with_unsent_requests().await.unwrap().is_empty());
    assert!(media_store.get_media_content(&renamed).await.unwrap().is_none());
    assert!(media_store.get_media_content(&local).await.unwrap().is_none());
    assert!(media_store.get_media_content(&kept[1]).await.unwrap().is_none());
    assert!(media_store.get_media_content(&stranded).await.unwrap().is_none());
}

#[async_test]
async fn test_send_raw_with_a_transaction_id() {
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;

    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().ok(event_id!("$1")).mock_once().mount().await;

    let q = room.send_queue();
    let (_, mut watch) = q.subscribe().await.unwrap();

    let txn = TransactionId::new();
    let content = Raw::new(&json!({ "msgtype": "m.text", "body": "hi" })).unwrap().cast_unchecked();
    let handle = q
        .send_raw(content, "m.room.message".to_owned())
        .with_transaction_id(txn.clone())
        .await
        .unwrap();
    assert_eq!(handle.transaction_id(), txn);

    // The local echo and the request carry it.
    assert_let_timeout!(Ok(RoomSendQueueUpdate::NewLocalEvent(echo)) = watch.recv());
    assert_eq!(echo.transaction_id, txn);
    assert_let_timeout!(
        Duration::from_secs(1),
        Ok(RoomSendQueueUpdate::SentEvent { transaction_id, .. }) = watch.recv()
    );
    assert_eq!(transaction_id, txn);

    let requests = mock.server().received_requests().await.unwrap();
    let sent = requests.iter().find(|r| r.url.path().contains("/send/")).unwrap();
    assert!(sent.url.path().ends_with(txn.as_str()));
}

/// Changed for Dirac: a media store that refuses one content, as a full disk
/// would, and remembers what it kept.
mod refusing_media_store {
    use super::*;
    use std::collections::BTreeMap;

    use matrix_sdk_base::media::store::{MediaRetentionPolicy, MediaStore, MediaStoreError};
    use matrix_sdk_common::cross_process_lock::CrossProcessLockGeneration;
    use ruma::OwnedMxcUri;

    /// Refuses to keep one content, as a full disk would, and remembers
    /// what it kept.
    #[derive(Debug)]
    pub(super) struct RefusingMediaStore {
        pub(super) inner: MemoryMediaStore,
        pub(super) refused: Vec<u8>,
        pub(super) kept: std::sync::Mutex<Vec<MediaRequestParameters>>,
    }

    #[cfg_attr(target_family = "wasm", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_family = "wasm"), async_trait::async_trait)]
    impl MediaStore for RefusingMediaStore {
        type Error = MediaStoreError;

        async fn try_take_leased_lock(
            &self,
            lease_duration_ms: u32,
            key: &str,
            holder: &str,
        ) -> Result<Option<CrossProcessLockGeneration>, Self::Error> {
            self.inner.try_take_leased_lock(lease_duration_ms, key, holder).await
        }

        async fn add_media_content(
            &self,
            request: &MediaRequestParameters,
            content: Vec<u8>,
            ignore_policy: IgnoreMediaRetentionPolicy,
        ) -> Result<(), Self::Error> {
            if content == self.refused {
                return Err(MediaStoreError::Backend("no space left on the device".into()));
            }
            self.kept.lock().unwrap().push(request.clone());
            self.inner.add_media_content(request, content, ignore_policy).await
        }

        async fn replace_media_key(
            &self,
            from: &MediaRequestParameters,
            to: &MediaRequestParameters,
        ) -> Result<(), Self::Error> {
            self.inner.replace_media_key(from, to).await
        }

        async fn get_media_content(
            &self,
            request: &MediaRequestParameters,
        ) -> Result<Option<Vec<u8>>, Self::Error> {
            self.inner.get_media_content(request).await
        }

        async fn remove_media_content(
            &self,
            request: &MediaRequestParameters,
        ) -> Result<(), Self::Error> {
            self.inner.remove_media_content(request).await
        }

        async fn remove_media_content_for_uri(&self, uri: &MxcUri) -> Result<(), Self::Error> {
            self.inner.remove_media_content_for_uri(uri).await
        }

        async fn remove_pinned_media_content(&self) -> Result<(), Self::Error> {
            self.inner.remove_pinned_media_content().await
        }

        async fn remove_unpinned_media_content(&self) -> Result<(), Self::Error> {
            self.inner.remove_unpinned_media_content().await
        }

        async fn add_media_owner(
            &self,
            uri: &ruma::MxcUri,
            room_id: &ruma::RoomId,
            event_id: Option<&ruma::EventId>,
        ) -> Result<(), Self::Error> {
            self.inner.add_media_owner(uri, room_id, event_id).await
        }

        async fn remove_media_content_owned_by(
            &self,
            room_id: &ruma::RoomId,
            event_id: Option<&ruma::EventId>,
        ) -> Result<(), Self::Error> {
            self.inner.remove_media_content_owned_by(room_id, event_id).await
        }

        async fn set_media_retention_policy(
            &self,
            policy: MediaRetentionPolicy,
        ) -> Result<(), Self::Error> {
            self.inner.set_media_retention_policy(policy).await
        }

        fn media_retention_policy(&self) -> MediaRetentionPolicy {
            self.inner.media_retention_policy()
        }

        async fn set_ignore_media_retention_policy(
            &self,
            request: &MediaRequestParameters,
            ignore_policy: IgnoreMediaRetentionPolicy,
        ) -> Result<(), Self::Error> {
            self.inner.set_ignore_media_retention_policy(request, ignore_policy).await
        }

        async fn clean(&self) -> Result<(), Self::Error> {
            self.inner.clean().await
        }

        async fn close(&self) -> Result<(), Self::Error> {
            self.inner.close().await
        }

        async fn reopen(&self) -> Result<(), Self::Error> {
            self.inner.reopen().await
        }

        async fn optimize(&self) -> Result<(), Self::Error> {
            self.inner.optimize().await
        }

        async fn get_size(&self) -> Result<Option<usize>, Self::Error> {
            self.inner.get_size().await
        }

        async fn media_sizes(
            &self,
            uris: &[OwnedMxcUri],
        ) -> Result<BTreeMap<OwnedMxcUri, u64>, Self::Error> {
            self.inner.media_sizes(uris).await
        }
    }
}

#[async_test]
async fn test_attachment_refused_by_the_media_store_leaves_nothing_cached() {
    use refusing_media_store::RefusingMediaStore;

    // The file fits, its thumbnail does not.
    let media_store = Arc::new(RefusingMediaStore {
        inner: MemoryMediaStore::new(),
        refused: b"thumbnail".to_vec(),
        kept: Default::default(),
    });
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .media_store(media_store.clone()),
            )
        })
        .build()
        .await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://sdk.rs/media")).expect(0).mount().await;
    mock.mock_room_send().ok(event_id!("$msg")).expect(0).mount().await;

    let thumbnail = Thumbnail {
        data: b"thumbnail".to_vec(),
        content_type: mime::IMAGE_JPEG,
        height: uint!(13),
        width: uint!(37),
        size: uint!(42),
    };
    let result = room
        .send_queue()
        .send_attachment(
            "surprise.jpeg",
            mime::IMAGE_JPEG,
            b"hello world".to_vec(),
            AttachmentConfig::new().thumbnail(Some(thumbnail)),
        )
        .await;
    assert_matches!(
        result,
        Err(RoomSendQueueError::StorageError(RoomSendQueueStorageError::MediaStoreError(_)))
    );

    // The file was kept for a moment, and is gone: nothing would ever remove
    // it, as it is kept whatever the retention policy.
    let kept = media_store.kept.lock().unwrap().clone();
    assert_eq!(kept.len(), 1);
    for request in &kept {
        assert!(media_store.get_media_content(request).await.unwrap().is_none());
    }
    // Nor was anything queued.
    let store = client.state_store();
    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());

    // A gallery whose second thumbnail does not fit takes back everything it
    // kept before: the first file and its thumbnail, and the second file.
    #[cfg(feature = "unstable-msc4274")]
    {
        media_store.kept.lock().unwrap().clear();
        let item = |data: &[u8], thumbnail: &[u8]| GalleryItemInfo {
            attachment_info: AttachmentInfo::Image(BaseImageInfo::default()),
            content_type: mime::IMAGE_JPEG,
            filename: "item.jpeg".into(),
            data: data.to_vec(),
            thumbnail: Some(Thumbnail {
                data: thumbnail.to_vec(),
                content_type: mime::IMAGE_JPEG,
                height: uint!(13),
                width: uint!(37),
                size: uint!(42),
            }),
            caption: None,
            extra_content: None,
        };
        let gallery = GalleryConfig::new()
            .add_item(item(b"first", b"first thumbnail"))
            .add_item(item(b"second", b"thumbnail"));
        let result = room.send_queue().send_gallery(gallery).await;
        assert_matches!(
            result,
            Err(RoomSendQueueError::StorageError(RoomSendQueueStorageError::MediaStoreError(_)))
        );
        let kept = media_store.kept.lock().unwrap().clone();
        assert_eq!(kept.len(), 3);
        for request in &kept {
            assert!(media_store.get_media_content(request).await.unwrap().is_none());
        }
        assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    }
}

// Changed for Dirac: the rows an attachment leaves when queueing it or taking
// it back was interrupted are removed with their media when the room's queue
// starts: they show nothing and hold up nothing.
#[async_test]
async fn test_rows_of_an_interrupted_attachment_are_removed() {
    use matrix_sdk_base::store::{QueueWedgeError, QueuedRequestKind};

    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://sdk.rs/media")).expect(0).mount().await;
    mock.mock_room_send().ok(event_id!("$later")).mock_once().mount().await;

    let store = client.state_store();
    let now = MilliSecondsSinceUnixEpoch::now();
    let media = |name: &str| MediaRequestParameters {
        source: MediaSource::Plain(format!("mxc://send-queue.localhost/{name}").into()),
        format: MediaFormat::File,
    };
    {
        let media_store = client.media_store().lock().await.unwrap();
        for name in ["orphan", "child"] {
            media_store
                .add_media_content(&media(name), b"bytes".to_vec(), IgnoreMediaRetentionPolicy::No)
                .await
                .unwrap();
        }
    }

    // An upload whose event was never written, stopped by an error that would
    // hold up the room for good.
    let upload = TransactionId::new();
    store
        .save_send_queue_request(
            room_id,
            upload.clone(),
            now,
            QueuedRequestKind::MediaUpload {
                content_type: "image/jpeg".to_owned(),
                cache_key: media("orphan"),
                thumbnail_source: None,
                related_to: TransactionId::new(),
                #[cfg(feature = "unstable-msc4274")]
                accumulated: vec![],
            },
            0,
        )
        .await
        .unwrap();
    store
        .update_send_queue_request_status(
            room_id,
            &upload,
            Some(QueueWedgeError::GenericApiError { msg: "stuck".to_owned() }),
        )
        .await
        .unwrap();

    // The upload of a file whose thumbnail's upload was taken back, and the
    // event that would finish them.
    let event = TransactionId::new();
    let file = TransactionId::new();
    store
        .save_dependent_queued_request(
            room_id,
            &TransactionId::new(),
            file.clone().into(),
            now,
            DependentQueuedRequestKind::UploadFileOrThumbnail {
                content_type: "image/jpeg".to_owned(),
                cache_key: media("child"),
                related_to: event.clone(),
                parent_is_thumbnail_upload: true,
            },
        )
        .await
        .unwrap();
    store
        .save_dependent_queued_request(
            room_id,
            &file,
            event.clone().into(),
            now,
            DependentQueuedRequestKind::FinishUpload {
                local_echo: Box::new(RoomMessageEventContent::text_plain("never")),
                file_upload: file.clone(),
                thumbnail_info: None,
                extra_content: None,
            },
        )
        .await
        .unwrap();

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty(), "nothing of them is shown");
    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    {
        let media_store = client.media_store().lock().await.unwrap();
        for name in ["orphan", "child"] {
            assert!(media_store.get_media_content(&media(name)).await.unwrap().is_none());
        }
    }

    // What is queued after them goes out.
    q.send(RoomMessageEventContent::text_plain("later").into()).await.unwrap();
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "later" });
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$later") });
}

// Changed for Dirac: writes an upload stopped by an error that would hold up
// the room for good, the event that finishes it if `with_event`, and a text
// queued after them, straight to the store. Returns the event's transaction
// id.
async fn store_a_stuck_upload_before_a_text(
    store: &DynStateStore,
    room_id: &ruma::RoomId,
    with_event: bool,
) -> OwnedTransactionId {
    use matrix_sdk_base::store::{QueueWedgeError, QueuedRequestKind};

    let now = MilliSecondsSinceUnixEpoch::now();
    let upload = TransactionId::new();
    let event = TransactionId::new();
    store
        .save_send_queue_request(
            room_id,
            upload.clone(),
            now,
            QueuedRequestKind::MediaUpload {
                content_type: "image/jpeg".to_owned(),
                cache_key: MediaRequestParameters {
                    source: MediaSource::Plain(owned_mxc_uri!("mxc://send-queue.localhost/stuck")),
                    format: MediaFormat::File,
                },
                thumbnail_source: None,
                related_to: event.clone(),
                #[cfg(feature = "unstable-msc4274")]
                accumulated: vec![],
            },
            0,
        )
        .await
        .unwrap();
    store
        .update_send_queue_request_status(
            room_id,
            &upload,
            Some(QueueWedgeError::GenericApiError { msg: "stuck".to_owned() }),
        )
        .await
        .unwrap();
    if with_event {
        store
            .save_dependent_queued_request(
                room_id,
                &upload,
                event.clone().into(),
                now,
                DependentQueuedRequestKind::FinishUpload {
                    local_echo: Box::new(RoomMessageEventContent::text_plain("stuck")),
                    file_upload: upload.clone(),
                    thumbnail_info: None,
                    extra_content: None,
                },
            )
            .await
            .unwrap();
    }
    let text = SerializableEventContent::new(&AnyMessageLikeEventContent::RoomMessage(
        RoomMessageEventContent::text_plain("later"),
    ))
    .unwrap();
    store
        .save_send_queue_request(room_id, TransactionId::new(), now, text.into(), 0)
        .await
        .unwrap();
    event
}

// Changed for Dirac: waits for the room's text to be sent, from the updates of
// the whole client's queue.
async fn sent_without_a_subscriber(updates: &mut Receiver<SendQueueUpdate>) -> bool {
    timeout(Duration::from_secs(5), async {
        loop {
            match updates.recv().await {
                Ok(SendQueueUpdate { update: RoomSendQueueUpdate::SentEvent { .. }, .. }) => {
                    return;
                }
                Ok(_) => {}
                Err(error) => panic!("the updates ended: {error}"),
            }
        }
    })
    .await
    .is_ok()
}

// Changed for Dirac: an upload that can never be sent at the head of a room's
// queue, with a text queued behind it before anything subscribes, is removed
// when the queue starts, even when the first look for it fails, and the text
// goes out.
#[async_test]
async fn test_a_stuck_head_left_by_an_attachment_goes_even_after_a_failed_look() {
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://sdk.rs/media")).expect(0).mount().await;
    mock.mock_room_send().ok(event_id!("$later")).mock_once().mount().await;

    // The room's queue is created stopped, so that the look can be made to
    // fail before its first pick.
    client.send_queue().set_enabled(false).await;
    store_a_stuck_upload_before_a_text(client.state_store(), room_id, false).await;
    let q = room.send_queue();
    q.fail_next_sweeps(1);
    // The task parks before the queue is enabled, so that only the enabling
    // wakes it: a wakeup it got before parking would make it look twice.
    sleep(Duration::from_millis(200)).await;
    let mut updates = client.send_queue().subscribe();
    client.send_queue().set_enabled(true).await;

    assert!(sent_without_a_subscriber(&mut updates).await, "the text behind it was sent");
    assert!(client.state_store().load_send_queue_requests(room_id).await.unwrap().is_empty());
}

// Changed for Dirac: when reading the local echoes finds that the stuck head
// the sending task is parked on can never be sent, it removes it and wakes the
// task, so the text queued behind it goes out without another action.
#[async_test]
async fn test_reading_the_echoes_wakes_the_queue_behind_a_removed_head() {
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://sdk.rs/media")).expect(0).mount().await;
    mock.mock_room_send().ok(event_id!("$later")).mock_once().mount().await;

    let store = client.state_store();
    let event = store_a_stuck_upload_before_a_text(store, room_id, true).await;
    let mut updates = client.send_queue().subscribe();
    let q = room.send_queue();
    // The task looks, finds the upload whole, and parks on it.
    sleep(Duration::from_millis(500)).await;
    assert_eq!(store.load_send_queue_requests(room_id).await.unwrap().len(), 2);

    // Its event goes, as when taking the attachment back fails halfway.
    store.remove_dependent_queued_request(room_id, &event.into()).await.unwrap();
    let (local_echoes, _watch) = q.subscribe().await.unwrap();
    assert_eq!(local_echoes.len(), 1, "only the text is shown");

    assert!(sent_without_a_subscriber(&mut updates).await, "the text behind it was sent");
}

// Changed for Dirac: an attachment whose queueing fails after its first write
// to the queue leaves no row and no media behind, and the queue goes on.
#[async_test]
async fn test_attachment_failing_after_its_first_queue_write_leaves_nothing() {
    use refusing_media_store::RefusingMediaStore;

    // The media store keeps everything, and says what it kept.
    let media_store = Arc::new(RefusingMediaStore {
        inner: MemoryMediaStore::new(),
        refused: Vec::new(),
        kept: Default::default(),
    });
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .media_store(media_store.clone()),
            )
        })
        .build()
        .await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://sdk.rs/media")).expect(0).mount().await;
    mock.mock_room_send().ok(event_id!("$later")).mock_once().mount().await;

    let q = room.send_queue();
    let mut global_watch = client.send_queue().subscribe();
    let (local_echoes, mut watch) = q.subscribe().await.unwrap();
    assert!(local_echoes.is_empty());

    let thumbnail = Thumbnail {
        data: b"thumbnail".to_vec(),
        content_type: mime::IMAGE_JPEG,
        height: uint!(13),
        width: uint!(37),
        size: uint!(42),
    };
    // The thumbnail's upload is written, and the file's, which depends on it,
    // fails.
    q.fail_next_media_write(1);
    let result = q
        .send_attachment(
            "surprise.jpeg",
            mime::IMAGE_JPEG,
            b"hello world".to_vec(),
            AttachmentConfig::new().thumbnail(Some(thumbnail)),
        )
        .await;
    assert_matches!(
        result,
        Err(RoomSendQueueError::StorageError(RoomSendQueueStorageError::StateStoreError(_)))
    );

    // No row is left, and then no media: the file and the thumbnail were kept
    // for a moment, and are gone.
    let store = client.state_store();
    assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    let kept = media_store.kept.lock().unwrap().clone();
    assert_eq!(kept.len(), 2);
    for request in &kept {
        assert!(media_store.get_media_content(request).await.unwrap().is_none());
    }

    // A gallery failing after its first write leaves nothing either.
    #[cfg(feature = "unstable-msc4274")]
    {
        media_store.kept.lock().unwrap().clear();
        let item = |data: &[u8]| GalleryItemInfo {
            attachment_info: AttachmentInfo::Image(BaseImageInfo::default()),
            content_type: mime::IMAGE_JPEG,
            filename: "item.jpeg".into(),
            data: data.to_vec(),
            thumbnail: None,
            caption: None,
            extra_content: None,
        };
        q.fail_next_media_write(1);
        let result = q
            .send_gallery(GalleryConfig::new().add_item(item(b"first")).add_item(item(b"second")))
            .await;
        assert_matches!(
            result,
            Err(RoomSendQueueError::StorageError(RoomSendQueueStorageError::StateStoreError(_)))
        );
        assert!(store.load_send_queue_requests(room_id).await.unwrap().is_empty());
        assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
        let kept = media_store.kept.lock().unwrap().clone();
        assert_eq!(kept.len(), 2);
        for request in &kept {
            assert!(media_store.get_media_content(request).await.unwrap().is_none());
        }
    }

    // A later message is sent.
    q.send(RoomMessageEventContent::text_plain("later").into()).await.unwrap();
    let (txn, _) = assert_update!((global_watch, watch) => local echo { body = "later" });
    assert_update!((global_watch, watch) => sent { txn = txn, event_id = event_id!("$later") });
    assert!(watch.is_empty());
}

/// Added for Dirac: the texts of the events sent, and whether the first two
/// went under the same transaction ID.
async fn texts_sent(mock: &MatrixMockServer) -> (Vec<serde_json::Value>, bool) {
    let sent = events_sent(mock).await;
    let same = sent.len() > 1 && sent[0].0 == sent[1].0;
    (sent.into_iter().map(|(_, content)| content["body"].clone()).collect(), same)
}

/// Added for Dirac: when a message is edited whose first try was not answered.
#[derive(Clone, Copy, PartialEq)]
enum EditedWhen {
    DuringTheTry,
    AfterIt,
    AfterARestart,
    /// The next try found that the sign-in had expired.
    AfterTheSignInExpired,
}

/// Added for Dirac: a message is edited while it is unknown whether its first
/// try arrived. The next one says what the edit says, never again what it
/// replaced; and the edit follows, for a homeserver that has the first.
#[async_test]
async fn test_an_edit_after_a_lost_answer_goes_into_the_message_and_follows_it() {
    for when in [
        EditedWhen::DuringTheTry,
        EditedWhen::AfterIt,
        EditedWhen::AfterARestart,
        EditedWhen::AfterTheSignInExpired,
    ] {
        let store = MemoryStore::new().into_state_store();
        let media_store = Arc::new(MemoryMediaStore::new());
        let mock = MatrixMockServer::new().await;
        let room_id = room_id!("!a:b.c");
        let mut client = client_on(&mock, &store, &media_store).await;
        let room = mock.sync_joined_room(&client, room_id).await;
        mock.mock_room_state_encryption().plain().mount().await;
        let lost = mock
            .mock_room_send()
            .respond_with(
                wiremock::ResponseTemplate::new(500).set_delay(Duration::from_millis(500)),
            )
            .expect(1)
            .mount_as_scoped()
            .await;
        let text = RoomMessageEventContent::text_plain;

        let mut queue = room.send_queue();
        let mut handle = queue.send(text("first").into()).await.unwrap();
        let during_the_try = when == EditedWhen::DuringTheTry;
        let wait = if during_the_try { 200 } else { 1000 };
        sleep(Duration::from_millis(wait)).await;
        assert_eq!(texts_sent(&mock).await.0, ["first"]);
        if when == EditedWhen::AfterARestart {
            drop((handle, queue, room, client));
            sleep(Duration::from_millis(300)).await;
            client = client_on(&mock, &store, &media_store).await;
            client.send_queue().set_enabled(false).await;
            queue = client.get_room(room_id).unwrap().send_queue();
            let (mut echoes, _) = queue.subscribe().await.unwrap();
            assert_let!(LocalEchoContent::Event { send_handle, .. } = echoes.remove(0).content);
            handle = send_handle;
        }
        if when == EditedWhen::AfterTheSignInExpired {
            let txn = &store.load_send_queue_requests(room_id).await.unwrap()[0].transaction_id;
            let expired = Some(QueueWedgeError::ExpiredAccessToken);
            store.update_send_queue_request_status(room_id, txn, expired).await.unwrap();
        }
        let edited = |body: &str| {
            Raw::new(&RoomMessageEventContent::text_plain(body)).unwrap().cast_unchecked()
        };
        let event_type = || "m.room.message".to_owned();
        // It cannot only be replaced: an edit has to follow.
        assert!(!handle.edit_raw_in_place(edited("second"), event_type()).await.unwrap());
        assert!(handle.edit_raw(edited("second"), event_type()).await.unwrap());
        if during_the_try {
            sleep(Duration::from_millis(800)).await;
        }
        // Edited once more: the newest counts, in the message and after it.
        assert!(handle.edit_raw(edited("third"), event_type()).await.unwrap());
        assert_eq!(texts_sent(&mock).await.0, ["first"]);
        drop(lost);

        let original = EventFactory::new()
            .text_msg("first")
            .event_id(event_id!("$first"))
            .sender(client.user_id().unwrap())
            .room(room_id)
            .into_event();
        mock.mock_room_event().ok(original).mount().await;
        mock.mock_room_send().ok(event_id!("$first")).mount().await;
        client.send_queue().set_enabled(true).await;
        queue.set_enabled(true);
        sleep(Duration::from_millis(500)).await;
        let (texts, same) = texts_sent(&mock).await;
        assert_eq!(texts, ["first", "third", "* third"]);
        assert!(same);
        assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum RefusedThen {
    /// It was edited before a later try was refused, and came after that.
    Edited,
    /// It was edited after a later try was refused, and came after that.
    EditedLater,
    /// It was edited, and came before a later try was refused.
    CameBefore,
}

/// Added for Dirac: a message whose first try arrived though its answer was
/// lost, and whose next one is refused with an edit in it: once a sync brings
/// it, it is sent, and the edit follows it.
#[async_test]
async fn test_a_refused_message_that_arrived_after_all_is_sent_and_its_edit_follows() {
    for how in [RefusedThen::Edited, RefusedThen::EditedLater, RefusedThen::CameBefore] {
        let mock = MatrixMockServer::new().await;
        let room_id = room_id!("!a:b.c");
        let client = mock.client_builder().build().await;
        let room = mock.sync_joined_room(&client, room_id).await;
        mock.mock_room_state_encryption().plain().mount().await;
        let lost = mock
            .mock_room_send()
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount_as_scoped()
            .await;
        let text = RoomMessageEventContent::text_plain;
        let queue = room.send_queue();
        let handle = queue.send(text("first").into()).await.unwrap();
        let txn = queue.subscribe().await.unwrap().0[0].transaction_id.clone();
        sleep(Duration::from_millis(500)).await;
        drop(lost);

        let factory = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
        let first = || {
            let first = factory.text_msg("first").event_id(event_id!("$first"));
            first.unsigned_transaction_id(&txn)
        };
        mock.mock_room_event().ok(first().into_event()).mount().await;
        let comes = async || {
            let update =
                JoinedRoomBuilder::new(room_id).add_timeline_event(first().into_raw_sync());
            mock.sync_room(&client, update).await;
            sleep(Duration::from_millis(500)).await;
        };
        let refused = mock
            .mock_room_send()
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({ "errcode": "M_FORBIDDEN", "error": "Not here" })),
            )
            .mount_as_scoped()
            .await;

        if how != RefusedThen::EditedLater {
            assert!(handle.edit(text("second").into()).await.unwrap());
        }
        if how == RefusedThen::CameBefore {
            comes().await;
        }
        let (_, mut updates) = queue.subscribe().await.unwrap();
        queue.set_enabled(true);
        sleep(Duration::from_millis(500)).await;
        if how == RefusedThen::EditedLater {
            assert!(handle.edit(text("second").into()).await.unwrap());
            sleep(Duration::from_millis(500)).await;
        }
        let edits = |texts: &[serde_json::Value]| {
            texts.iter().filter(|text| **text == json!("* second")).count()
        };
        if how != RefusedThen::CameBefore {
            assert_eq!(edits(&texts_sent(&mock).await.0), 0, "{how:?}: nothing to edit yet");
            assert_eq!(queue.subscribe().await.unwrap().0.len(), 1, "{how:?}");
            comes().await;
        }

        // The edit is what was refused now, and waits for the user.
        assert_eq!(edits(&texts_sent(&mock).await.0), 1, "{how:?}");
        let mut sent = None;
        while let Ok(update) = updates.try_recv() {
            if let RoomSendQueueUpdate::SentEvent { transaction_id, event_id } = update {
                assert_eq!((transaction_id, &*event_id), (txn.clone(), event_id!("$first")));
                sent = Some(());
            }
        }
        assert!(sent.is_some(), "{how:?}: the message is sent");
        let (echoes, _) = queue.subscribe().await.unwrap();
        assert_eq!(echoes.len(), 1, "{how:?}");
        assert_let!(LocalEchoContent::Event { send_handle, send_error, .. } = &echoes[0].content);
        assert!(send_error.is_some());

        drop(refused);
        mock.mock_room_send().ok(event_id!("$edit")).expect(1).mount().await;
        send_handle.unwedge().await.unwrap();
        sleep(Duration::from_millis(500)).await;
        assert!(queue.subscribe().await.unwrap().0.is_empty(), "{how:?}");
    }
}

/// Added for Dirac: the same after a restart, where nothing tells of the first
/// try but the sync, which brings the message while it is being refused.
#[async_test]
async fn test_a_message_refused_after_a_restart_is_sent_when_it_came_meanwhile() {
    let store = MemoryStore::new().into_state_store();
    let media_store = Arc::new(MemoryMediaStore::new());
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = client_on(&mock, &store, &media_store).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_state_encryption().plain().mount().await;
    let lost = mock
        .mock_room_send()
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount_as_scoped()
        .await;
    let text = RoomMessageEventContent::text_plain;
    let queue = room.send_queue();
    let handle = queue.send(text("first").into()).await.unwrap();
    let txn = queue.subscribe().await.unwrap().0[0].transaction_id.clone();
    sleep(Duration::from_millis(500)).await;
    assert!(handle.edit(text("second").into()).await.unwrap());
    drop((lost, handle, queue, room, client));
    sleep(Duration::from_millis(300)).await;

    let refusal = json!({ "errcode": "M_FORBIDDEN", "error": "Not here" });
    mock.mock_room_send()
        .respond_with(
            ResponseTemplate::new(403).set_body_json(refusal).set_delay(Duration::from_millis(600)),
        )
        .mount()
        .await;
    let client = client_on(&mock, &store, &media_store).await;
    let factory = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
    let first = || {
        let first = factory.text_msg("first").event_id(event_id!("$first"));
        first.unsigned_transaction_id(&txn)
    };
    mock.mock_room_event().ok(first().into_event()).mount().await;
    client.send_queue().set_enabled(true).await;
    let queue = client.get_room(room_id).unwrap().send_queue();
    queue.set_enabled(true);
    sleep(Duration::from_millis(200)).await;
    let update = JoinedRoomBuilder::new(room_id).add_timeline_event(first().into_raw_sync());
    mock.sync_room(&client, update).await;
    sleep(Duration::from_millis(2000)).await;

    assert_eq!(texts_sent(&mock).await.0, ["first", "second", "* second"]);
    let (echoes, _) = queue.subscribe().await.unwrap();
    assert_eq!(echoes.len(), 1, "the refused edit");
    assert_ne!(echoes[0].transaction_id, txn);
}

/// Added for Dirac: the edit that follows a refused message a sync brought
/// reads it in the event cache, not at the homeserver, also when the cache
/// takes long over another room of that sync.
#[async_test]
async fn test_an_edit_waits_until_the_event_cache_has_what_arrived() {
    let events = ControlledMemoryStore::new();
    let mock = MatrixMockServer::new().await;
    let client = mock
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                    .event_cache_store(events.clone()),
            )
        })
        .build()
        .await;
    client.event_cache().unwrap();
    let (other_id, room_id) = (room_id!("!a:b.c"), room_id!("!b:b.c"));
    mock.sync_joined_room(&client, other_id).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_state_encryption().plain().mount().await;
    let refusal = json!({ "errcode": "M_FORBIDDEN", "error": "Not here" });
    mock.mock_room_send().error500().mock_once().mount().await;
    mock.mock_room_send().respond_with_code_and_json(403, refusal).mount().await;

    let text = RoomMessageEventContent::text_plain;
    let queue = room.send_queue();
    let handle = queue.send(text("first").into()).await.unwrap();
    let txn = handle.transaction_id().to_owned();
    sleep(Duration::from_millis(500)).await;
    queue.set_enabled(true);
    sleep(Duration::from_millis(500)).await;
    assert!(handle.edit(text("second").into()).await.unwrap());
    // It is refused once more, with the new text.
    sleep(Duration::from_millis(500)).await;
    let edits = async || {
        let texts = texts_sent(&mock).await.0;
        texts.iter().filter(|text| **text == json!("* second")).count()
    };

    let own = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
    let first = || own.text_msg("first").event_id(event_id!("$first"));
    mock.mock_room_event().ok(first().into_event()).expect(0).mount().await;
    let other = EventFactory::new().room(other_id).sender(User::Alice);
    let other = other.text_msg("elsewhere").event_id(event_id!("$other"));
    let first = first().unsigned_transaction_id(&txn).into_raw_sync();
    events.block_writes();
    let sync = async {
        mock.mock_sync()
            .ok_and_run(&client, |sync| {
                sync.add_joined_room(JoinedRoomBuilder::new(other_id).add_timeline_event(other));
                sync.add_joined_room(JoinedRoomBuilder::new(room_id).add_timeline_event(first));
            })
            .await;
    };
    let meanwhile = async {
        sleep(Duration::from_millis(1000)).await;
        assert_eq!(edits().await, 0);
        events.unblock_writes();
    };
    tokio::join!(sync, meanwhile);
    sleep(Duration::from_millis(500)).await;
    assert_eq!(edits().await, 1);
}

/// Added for Dirac: a message of this run that surely never arrived says what
/// an edit says, and no edit follows it: queued while offline, refused for a
/// while, and tried without a connection.
#[async_test]
async fn test_an_edit_of_a_message_that_never_arrived_goes_into_it() {
    let store = MemoryStore::new().into_state_store();
    let media_store = Arc::new(MemoryMediaStore::new());
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let text = RoomMessageEventContent::text_plain;
    let edited =
        |body: &str| Raw::new(&RoomMessageEventContent::text_plain(body)).unwrap().cast_unchecked();
    let event_type = || "m.room.message".to_owned();
    mock.mock_room_state_encryption().plain().mount().await;

    let client = client_on(&mock, &store, &media_store).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    client.send_queue().set_enabled(false).await;
    let queue = room.send_queue();
    let handle = queue.send(text("offline").into()).await.unwrap();
    assert!(handle.edit_raw_in_place(edited("offline 2"), event_type()).await.unwrap());

    // Online, and asked to wait.
    let busy = mock
        .mock_room_send()
        .respond_with(wiremock::ResponseTemplate::new(429).set_body_json(serde_json::json!({
            "errcode": "M_LIMIT_EXCEEDED", "error": "Too many", "retry_after_ms": 100,
        })))
        .mount_as_scoped()
        .await;
    client.send_queue().set_enabled(true).await;
    queue.set_enabled(true);
    sleep(Duration::from_millis(500)).await;
    let last = edited("offline 3");
    while !handle.edit_raw_in_place(last.clone(), event_type()).await.unwrap() {
        sleep(Duration::from_millis(50)).await;
    }
    let tried = texts_sent(&mock).await.0;
    assert!(!tried.is_empty() && tried.iter().all(|text| text == "offline 2"), "{tried:?}");
    drop(busy);

    mock.mock_room_send().ok(event_id!("$sent")).mount().await;
    for _ in 0..100 {
        queue.set_enabled(true);
        sleep(Duration::from_millis(100)).await;
        if store.load_send_queue_requests(room_id).await.unwrap().is_empty() {
            break;
        }
    }
    let sent = texts_sent(&mock).await.0;
    assert_eq!(sent.last().unwrap(), "offline 3");
    assert!(sent.iter().all(|text| !text.as_str().unwrap().starts_with('*')), "{sent:?}");
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
    drop((handle, queue, room, client));
    sleep(Duration::from_millis(300)).await;

    // Without a connection.
    let config = StoreConfig::new(CrossProcessLockConfig::SingleProcess)
        .state_store(store.clone())
        .media_store(media_store.clone());
    let client = mock
        .client_builder()
        .on_builder(|builder| builder.store_config(config).homeserver_url("http://127.0.0.1:1"))
        .build()
        .await;
    let queue = client.get_room(room_id).unwrap().send_queue();
    let handle = queue.send(text("unreachable").into()).await.unwrap();
    for _ in 0..100 {
        sleep(Duration::from_millis(100)).await;
        if !queue.is_enabled() {
            break;
        }
    }
    assert!(!queue.is_enabled(), "it was tried");
    let last = edited("unreachable 2");
    assert!(handle.edit_raw_in_place(last, event_type()).await.unwrap());
    let (echoes, _) = queue.subscribe().await.unwrap();
    assert_let!(LocalEchoContent::Event { serialized_event, .. } = &echoes[0].content);
    assert_let!(
        AnyMessageLikeEventContent::RoomMessage(shown) = serialized_event.deserialize().unwrap()
    );
    assert_eq!(shown.body(), "unreachable 2");
    assert!(store.load_dependent_queued_requests(room_id).await.unwrap().is_empty());
}

/// Added for Dirac: when a message is deleted whose answer has not come.
#[derive(Clone, Copy, Debug, PartialEq)]
enum DeletedWhen {
    BeforeAnyTry,
    DuringTheTry,
    AfterIt,
}

/// Added for Dirac: a message is deleted while it is unknown whether it
/// arrived. It is not sent again. If the homeserver has it, a sync brings it
/// back: it is shown to nobody here, and redacted there, once.
#[async_test]
async fn test_a_deleted_message_that_arrived_is_redacted_when_it_comes_back() {
    for when in [DeletedWhen::BeforeAnyTry, DeletedWhen::DuringTheTry, DeletedWhen::AfterIt] {
        let mock = MatrixMockServer::new().await;
        let room_id = room_id!("!a:b.c");
        let client = mock.client_builder().build().await;
        let room = mock.sync_joined_room(&client, room_id).await;
        mock.mock_room_state_encryption().plain().mount().await;
        let before = when == DeletedWhen::BeforeAnyTry;
        mock.mock_room_send()
            .respond_with(ResponseTemplate::new(500).set_delay(Duration::from_millis(500)))
            .expect(if before { 0 } else { 1 })
            .mount()
            .await;
        mock.mock_room_redact()
            .ok(event_id!("$redaction"))
            .expect(if before { 0 } else { 1 })
            .mount()
            .await;

        let queue = room.send_queue();
        queue.set_enabled(!before);
        let text = RoomMessageEventContent::text_plain;
        let handle = queue.send(text("wrong room").into()).await.unwrap();
        let (echoes, _) = queue.subscribe().await.unwrap();
        let txn = echoes[0].transaction_id.clone();
        let wait = if when == DeletedWhen::AfterIt { 1000 } else { 200 };
        sleep(Duration::from_millis(wait)).await;
        assert!(handle.abort_with_reason(Some("oops".to_owned())).await.unwrap());
        sleep(Duration::from_millis(1000)).await;
        queue.set_enabled(true);
        sleep(Duration::from_millis(300)).await;
        assert!(queue.subscribe().await.unwrap().0.is_empty());

        // Another device's message says the same; only this one's is told by
        // its transaction ID. The homeserver may give it twice.
        let mut updates = client.subscribe_to_room_updates(room_id);
        let factory = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
        for (own, other) in
            [(event_id!("$own"), event_id!("$other")), (event_id!("$own"), event_id!("$later"))]
        {
            let mut events = vec![factory.text_msg("wrong room").event_id(other).into_raw_sync()];
            if !before {
                let own = factory.text_msg("wrong room").event_id(own);
                events.insert(0, own.unsigned_transaction_id(&txn).into_raw_sync());
            }
            let update = JoinedRoomBuilder::new(room_id).add_timeline_bulk(events);
            mock.sync_room(&client, update).await;
            assert_let!(Ok(RoomUpdate::Joined { updates, .. }) = updates.recv().await);
            let shown: Vec<_> =
                updates.timeline.events.iter().filter_map(|event| event.event_id()).collect();
            assert_eq!(shown, [other], "{when:?}");
            sleep(Duration::from_millis(300)).await;
        }

        let requests = mock.server().received_requests().await.unwrap();
        let redactions: Vec<_> =
            requests.iter().filter(|request| request.url.path().contains("/redact/")).collect();
        if !before {
            assert!(redactions[0].url.path().contains("/redact/$own/"));
            assert_eq!(redactions[0].body_json::<serde_json::Value>().unwrap()["reason"], "oops");
        }
        assert_eq!(redactions.len(), usize::from(!before));
        assert!(queue.subscribe().await.unwrap().0.is_empty());
    }
}

/// Added for Dirac: a reaction arrives, its answer is lost, and the homeserver
/// calls the next try of it a duplicate. The one a sync brings then stays, but
/// for one the user took back during that try.
#[async_test]
async fn test_a_reaction_that_arrived_and_is_called_a_duplicate_stays() {
    for taken_back in [false, true] {
        let mock = MatrixMockServer::new().await;
        let room_id = room_id!("!a:b.c");
        let client = mock.client_builder().build().await;
        let room = mock.sync_joined_room(&client, room_id).await;
        mock.mock_room_state_encryption().plain().mount().await;
        mock.mock_room_send().error500().mock_once().mount().await;
        let duplicate = json!({ "errcode": "M_DUPLICATE_ANNOTATION", "error": "Already there" });
        mock.mock_room_send()
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(duplicate)
                    .set_delay(Duration::from_millis(500)),
            )
            .mock_once()
            .mount()
            .await;
        mock.mock_room_redact()
            .ok(event_id!("$redaction"))
            .expect(u64::from(taken_back))
            .mount()
            .await;

        let queue = room.send_queue();
        let (_, mut watch) = queue.subscribe().await.unwrap();
        let reaction =
            ReactionEventContent::new(Annotation::new(owned_event_id!("$1"), "👍".to_owned()));
        let handle = queue.send(reaction.into()).await.unwrap();
        let txn = handle.transaction_id().to_owned();
        let mut until = async |wanted: fn(&RoomSendQueueUpdate) -> bool| {
            while !wanted(
                &timeout(Duration::from_secs(5), watch.recv()).await.expect("in time").unwrap(),
            ) {}
        };
        until(|update| matches!(update, RoomSendQueueUpdate::SendError { .. })).await;
        queue.set_enabled(true);
        sleep(Duration::from_millis(200)).await;
        let gone: fn(&RoomSendQueueUpdate) -> bool =
            |update| matches!(update, RoomSendQueueUpdate::CancelledLocalEvent { .. });
        if taken_back {
            assert!(handle.abort().await.unwrap());
            until(gone).await;
        }
        // The duplicate is dropped.
        until(gone).await;

        let mut updates = client.subscribe_to_room_updates(room_id);
        let factory = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
        let arrived = factory
            .reaction(event_id!("$1"), "👍")
            .event_id(event_id!("$own"))
            .unsigned_transaction_id(&txn);
        mock.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(arrived)).await;
        assert_let!(Ok(RoomUpdate::Joined { updates, .. }) = updates.recv().await);
        assert_eq!(updates.timeline.events.len(), usize::from(!taken_back));
        sleep(Duration::from_millis(500)).await;
        assert!(queue.subscribe().await.unwrap().0.is_empty());
    }
}

/// Added for Dirac: how an event is taken back that a sync brings while it is
/// still in the queue.
#[derive(Clone, Copy, Debug, PartialEq)]
enum TakenBack {
    /// During the next try, which is answered with a duplicate.
    ThenCalledADuplicate,
    /// During the next try, which fails as well.
    ThenFailedAgain,
    /// Before the next try, once the sync was there.
    AfterTheSync,
}

/// Added for Dirac: an event arrives, its answer is lost, and a sync brings it
/// before the next try is answered. One the user takes back in between is
/// redacted, once, and not sent again.
#[async_test]
async fn test_an_event_taken_back_that_a_sync_brings_during_the_try_is_redacted() {
    use TakenBack::{AfterTheSync, ThenCalledADuplicate, ThenFailedAgain};
    for how in [ThenCalledADuplicate, ThenFailedAgain, AfterTheSync] {
        let mock = MatrixMockServer::new().await;
        let room_id = room_id!("!a:b.c");
        let client = mock.client_builder().build().await;
        let room = mock.sync_joined_room(&client, room_id).await;
        mock.mock_room_state_encryption().plain().mount().await;
        mock.mock_room_send().error500().mock_once().mount().await;
        let answer = match how {
            ThenCalledADuplicate => {
                let error = "Already there";
                ResponseTemplate::new(400)
                    .set_body_json(json!({ "errcode": "M_DUPLICATE_ANNOTATION", "error": error }))
            }
            _ => ResponseTemplate::new(500),
        };
        mock.mock_room_send()
            .respond_with(answer.set_delay(Duration::from_millis(1000)))
            .expect(if how == AfterTheSync { 0 } else { 1 })
            .mount()
            .await;
        mock.mock_room_redact().ok(event_id!("$redaction")).expect(1).mount().await;

        let queue = room.send_queue();
        let reaction = Annotation::new(owned_event_id!("$1"), "👍".to_owned());
        let handle = queue.send(ReactionEventContent::new(reaction).into()).await.unwrap();
        let txn = handle.transaction_id().to_owned();
        sleep(Duration::from_millis(500)).await;
        let taken_back = async || {
            assert!(handle.abort_with_reason(Some("oops".to_owned())).await.unwrap(), "{how:?}");
        };
        if how != AfterTheSync {
            queue.set_enabled(true);
            sleep(Duration::from_millis(200)).await;
            taken_back().await;
        }
        let factory = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
        let arrived = factory
            .reaction(event_id!("$1"), "👍")
            .event_id(event_id!("$own"))
            .unsigned_transaction_id(&txn);
        mock.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(arrived)).await;
        if how == AfterTheSync {
            taken_back().await;
        }
        sleep(Duration::from_millis(1500)).await;
        queue.set_enabled(true);
        sleep(Duration::from_millis(500)).await;

        let requests = mock.server().received_requests().await.unwrap();
        let redaction = requests.iter().find(|request| request.url.path().contains("/redact/"));
        let redaction = redaction.unwrap_or_else(|| panic!("{how:?}: it is redacted"));
        assert!(redaction.url.path().contains("/redact/$own/"), "{how:?}");
        assert_eq!(redaction.body_json::<serde_json::Value>().unwrap()["reason"], "oops");
        assert!(queue.subscribe().await.unwrap().0.is_empty(), "{how:?}");
    }
}

/// Added for Dirac: when the app closes after the user took an event back that
/// had arrived, with its answer lost.
#[derive(Clone, Copy, Debug, PartialEq)]
enum ClosedWhen {
    /// While it is being sent again.
    DuringTheTry,
    /// While it waits for its next try.
    WhileItWaits,
    /// Once that it was taken back is stored, before it is out of the queue.
    BeforeItLeavesTheQueue,
    /// Once a sync brought it, before its redaction is answered.
    AfterTheSync,
    /// Once its try is answered, before its redaction is.
    AfterTheAnswer,
}

/// Added for Dirac: whenever the app closes, the next start does not send what
/// was taken back again, shows it to nobody and redacts it once, whether a sync
/// or a page of the history brings it: a message, a reaction and an edit.
#[async_test]
async fn test_what_was_taken_back_is_redacted_after_a_restart_at_any_moment() {
    use ClosedWhen::*;
    let edit = RoomMessageEventContent::text_plain("* new").make_replacement(
        matrix_sdk::ruma::events::room::message::ReplacementMetadata::new(
            owned_event_id!("$1"),
            None,
        ),
    );
    let reaction = Annotation::new(owned_event_id!("$1"), "👍".to_owned());
    let contents: [AnyMessageLikeEventContent; 3] = [
        RoomMessageEventContent::text_plain("wrong room").into(),
        ReactionEventContent::new(reaction).into(),
        edit.into(),
    ];
    let moments =
        [DuringTheTry, WhileItWaits, BeforeItLeavesTheQueue, AfterTheSync, AfterTheAnswer];
    for (when, content) in
        moments.into_iter().flat_map(|when| contents.clone().map(|content| (when, content)))
    {
        for by_page in [false, true] {
            let brought = !matches!(when, AfterTheSync | AfterTheAnswer);
            if by_page && !brought {
                continue;
            }
            let what = format!("{when:?}, {:?}, by a page: {by_page}", content.event_type());
            let store = MemoryStore::new().into_state_store();
            let media_store = Arc::new(MemoryMediaStore::new());
            let mock = MatrixMockServer::new().await;
            let room_id = room_id!("!a:b.c");
            let client = client_on(&mock, &store, &media_store).await;
            let room = mock.sync_joined_room(&client, room_id).await;
            mock.mock_room_state_encryption().plain().mount().await;
            mock.mock_room_send().error500().mock_once().mount().await;
            // Longer than the test takes: the app that closes hears nothing.
            let never = || ResponseTemplate::new(500).set_delay(Duration::from_secs(600));
            let hangs = if when == AfterTheAnswer {
                mock.mock_room_send().ok(event_id!("$own")).mount_as_scoped().await
            } else {
                mock.mock_room_send().respond_with(never()).mount_as_scoped().await
            };
            let unanswered = mock.mock_room_redact().respond_with(never()).mount_as_scoped().await;

            let queue = room.send_queue();
            let raw = Raw::new(&content).unwrap();
            let event_type = content.event_type().to_string();
            let sent = queue.send_raw(raw.clone(), event_type.clone()).await.unwrap();
            let txn = sent.transaction_id().to_owned();
            let own = client.user_id().unwrap().to_owned();
            let arrived = || {
                let event = json!({
                    "type": event_type, "event_id": "$own", "sender": own, "room_id": room_id,
                    "origin_server_ts": 1, "content": raw, "unsigned": { "transaction_id": txn },
                });
                Raw::new(&event).unwrap()
            };
            sleep(Duration::from_millis(300)).await;
            match when {
                DuringTheTry => {
                    queue.set_enabled(true);
                    sleep(Duration::from_millis(200)).await;
                    assert!(sent.abort().await.unwrap());
                }
                WhileItWaits => assert!(sent.abort().await.unwrap()),
                BeforeItLeavesTheQueue => {
                    let at = MilliSecondsSinceUnixEpoch::now();
                    let list = json!([{ "room": room_id, "txn": txn, "at": at }]);
                    let list = serde_json::to_vec(&list).unwrap();
                    store.set_custom_value(b"dirac.taken_back", list).await.unwrap();
                }
                AfterTheSync => {
                    assert!(sent.abort().await.unwrap());
                    queue.set_enabled(true);
                    let update = JoinedRoomBuilder::new(room_id)
                        .add_timeline_event(arrived().cast_unchecked::<AnySyncTimelineEvent>());
                    mock.sync_room(&client, update).await;
                }
                AfterTheAnswer => {
                    drop(hangs);
                    let slow = ResponseTemplate::new(200)
                        .set_body_json(json!({ "event_id": "$own" }))
                        .set_delay(Duration::from_millis(400));
                    let _slow = mock.mock_room_send().respond_with(slow).mount_as_scoped().await;
                    queue.set_enabled(true);
                    sleep(Duration::from_millis(200)).await;
                    assert!(sent.abort().await.unwrap());
                    sleep(Duration::from_millis(400)).await;
                }
            }
            sleep(Duration::from_millis(200)).await;
            let tries = events_sent(&mock).await.len();
            let redacting = async || {
                let requests = mock.server().received_requests().await.unwrap();
                let of_it = |request: &&Request| request.url.path().contains("/redact/$own/");
                requests.iter().filter(of_it).count()
            };
            assert_eq!(redacting().await, usize::from(!brought), "{what}");
            drop(unanswered);
            mock.mock_room_redact().ok(event_id!("$redaction")).mount().await;

            // What the first app holds is lost, but for its stores.
            let next = client_on(&mock, &store, &media_store).await;
            next.send_queue().set_enabled(false).await;
            next.send_queue().set_enabled(true).await;
            let next_room = next.get_room(room_id).unwrap();
            let shown = next_room.send_queue().subscribe().await.unwrap().0;
            assert!(!shown.iter().any(|echo| echo.transaction_id == txn), "{what}");
            sleep(Duration::from_millis(300)).await;
            for _ in 0..2 {
                if by_page {
                    let page = RoomMessagesResponseTemplate::default()
                        .events(vec![arrived().cast_unchecked::<AnyTimelineEvent>()]);
                    mock.mock_room_messages().ok(page).mock_once().mount().await;
                    let page = next_room.messages(MessagesOptions::backward()).await.unwrap();
                    assert!(page.chunk.is_empty(), "{what}");
                } else if brought {
                    let mut updates = next.subscribe_to_room_updates(room_id);
                    let update = JoinedRoomBuilder::new(room_id)
                        .add_timeline_event(arrived().cast_unchecked::<AnySyncTimelineEvent>());
                    mock.sync_room(&next, update).await;
                    assert_let!(Ok(RoomUpdate::Joined { updates, .. }) = updates.recv().await);
                    assert!(updates.timeline.events.is_empty(), "{what}");
                }
                sleep(Duration::from_millis(300)).await;
            }
            assert_eq!(redacting().await, 1 + usize::from(!brought), "{what}");
            assert_eq!(events_sent(&mock).await.len(), tries, "{what}: it is sent again");
            assert_eq!(store.get_custom_value(b"dirac.taken_back").await.unwrap(), None, "{what}");
        }
    }
}

/// Added for Dirac: what was taken back in a room is forgotten once the user
/// left the room, here or while the app was closed.
#[async_test]
async fn test_what_was_taken_back_is_forgotten_with_its_room() {
    let mock = MatrixMockServer::new().await;
    let store = MemoryStore::new().into_state_store();
    let media_store = Arc::new(MemoryMediaStore::new());
    let client = client_on(&mock, &store, &media_store).await;
    let (left, stays) = (room_id!("!left:b.c"), room_id!("!stays:b.c"));
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().error500().mount().await;
    for room_id in [left, stays] {
        let room = mock.sync_joined_room(&client, room_id).await;
        let content = RoomMessageEventContent::text_plain("wrong room");
        let sent = room.send_queue().send(content.into()).await.unwrap();
        sleep(Duration::from_millis(300)).await;
        assert!(sent.abort().await.unwrap());
    }
    let rooms = async || {
        let list = store.get_custom_value(b"dirac.taken_back").await.unwrap();
        let list: Vec<serde_json::Value> =
            list.map(|list| serde_json::from_slice(&list).unwrap()).unwrap_or_default();
        list.iter().map(|entry| entry["room"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(rooms().await, [left.as_str(), stays.as_str()]);
    mock.sync_room(&client, LeftRoomBuilder::new(left)).await;
    assert_eq!(rooms().await, [stays.as_str()]);

    // Left with nobody looking at the list.
    let list = json!([{ "room": left, "txn": "a", "at": MilliSecondsSinceUnixEpoch::now() }]);
    store
        .set_custom_value(b"dirac.taken_back", serde_json::to_vec(&list).unwrap())
        .await
        .unwrap();
    let next = client_on(&mock, &store, &media_store).await;
    next.send_queue().set_enabled(false).await;
    assert!(rooms().await.is_empty());
}

/// Added for Dirac: what was taken back holds in a room that is not known at the
/// start, as the cache was cleared: the sync that tells of it brings the event.
#[async_test]
async fn test_what_was_taken_back_is_redacted_in_a_room_the_first_sync_tells_of() {
    let mock = MatrixMockServer::new().await;
    let store = MemoryStore::new().into_state_store();
    let room_id = room_id!("!a:b.c");
    let list = json!([{ "room": room_id, "txn": "a", "at": MilliSecondsSinceUnixEpoch::now() }]);
    store
        .set_custom_value(b"dirac.taken_back", serde_json::to_vec(&list).unwrap())
        .await
        .unwrap();
    let client = client_on(&mock, &store, &Arc::new(MemoryMediaStore::new())).await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_redact().ok(event_id!("$redaction")).mock_once().mount().await;
    client.send_queue().set_enabled(false).await;
    assert!(store.get_custom_value(b"dirac.taken_back").await.unwrap().is_some());
    client.send_queue().set_enabled(true).await;

    let mut updates = client.subscribe_to_room_updates(room_id);
    let event = json!({
        "type": "m.room.message", "event_id": "$own", "sender": client.user_id(),
        "origin_server_ts": 1, "content": { "msgtype": "m.text", "body": "wrong room" },
        "unsigned": { "transaction_id": "a" },
    });
    let event = Raw::new(&event).unwrap().cast_unchecked::<AnySyncTimelineEvent>();
    mock.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(event)).await;
    assert_let!(Ok(RoomUpdate::Joined { updates, .. }) = updates.recv().await);
    assert!(updates.timeline.events.is_empty());
    sleep(Duration::from_millis(300)).await;
    assert_eq!(store.get_custom_value(b"dirac.taken_back").await.unwrap(), None);
}

/// Added for Dirac: a client that starts with an event on the list of what was
/// taken back, sent as "a", in the room `!a:b.c`; and the event.
async fn started_with_one_taken_back(
    mock: &MatrixMockServer,
    store: &Arc<DynStateStore>,
) -> (Client, matrix_sdk::Room, Raw<AnyTimelineEvent>) {
    let room_id = room_id!("!a:b.c");
    let list = json!([{ "room": room_id, "txn": "a", "at": MilliSecondsSinceUnixEpoch::now() }]);
    let list = serde_json::to_vec(&list).unwrap();
    store.set_custom_value(b"dirac.taken_back", list).await.unwrap();
    let client = client_on(mock, store, &Arc::new(MemoryMediaStore::new())).await;
    mock.mock_room_state_encryption().plain().mount().await;
    client.send_queue().set_enabled(false).await;
    client.send_queue().set_enabled(true).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    let event = json!({
        "type": "m.room.message", "event_id": "$own", "sender": client.user_id(),
        "room_id": room_id, "origin_server_ts": 1,
        "content": { "msgtype": "m.text", "body": "wrong room" },
        "unsigned": { "transaction_id": "a" },
    });
    (client, room, Raw::new(&event).unwrap().cast_unchecked())
}

/// Added for Dirac: how often the homeserver was asked to redact the event.
async fn redactions_of(mock: &MatrixMockServer, event_id: &str) -> usize {
    let requests = mock.server().received_requests().await.unwrap();
    let path = format!("/redact/{event_id}/");
    requests.iter().filter(|request| request.url.path().contains(&path)).count()
}

/// Added for Dirac: a page of the history that nobody waits for any more, while
/// the queue is busy, still redacts what it brought.
#[async_test]
async fn test_what_was_taken_back_is_redacted_by_a_page_nobody_waits_for() {
    let mock = MatrixMockServer::new().await;
    let store = MemoryStore::new().into_state_store();
    let (_client, room, event) = started_with_one_taken_back(&mock, &store).await;

    // The queue holds its lock while it redacts what was just sent.
    let slow = |event_id: &str, by: u64| {
        ResponseTemplate::new(200)
            .set_body_json(json!({ "event_id": event_id }))
            .set_delay(Duration::from_millis(by))
    };
    mock.mock_room_send().respond_with(slow("$busy", 300)).mock_once().mount().await;
    mock.mock_room_redact().respond_with(slow("$redaction", 1000)).mount().await;
    let content = RoomMessageEventContent::text_plain("busy");
    let busy = room.send_queue().send(content.into()).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    assert!(busy.abort().await.unwrap());
    sleep(Duration::from_millis(500)).await;
    assert_eq!(redactions_of(&mock, "$busy").await, 1);

    let page = RoomMessagesResponseTemplate::default().events(vec![event]);
    mock.mock_room_messages().ok(page).mount().await;
    let page = room.messages(MessagesOptions::backward());
    timeout(Duration::from_millis(200), page).await.expect_err("the queue is busy");
    assert_eq!(redactions_of(&mock, "$own").await, 0);

    sleep(Duration::from_millis(2500)).await;
    assert_eq!(redactions_of(&mock, "$own").await, 1);
    assert_eq!(store.get_custom_value(b"dirac.taken_back").await.unwrap(), None);
    assert!(room.messages(MessagesOptions::backward()).await.unwrap().chunk.is_empty());
}

/// Added for Dirac: what was taken back is found, too, among the events around
/// another and those that relate to one, a thread's.
#[async_test]
async fn test_what_was_taken_back_is_redacted_when_a_thread_or_a_context_brings_it() {
    for what in ["relations", "before", "after", "center"] {
        let mock = MatrixMockServer::new().await;
        let store = MemoryStore::new().into_state_store();
        let (_client, room, event) = started_with_one_taken_back(&mock, &store).await;
        mock.mock_room_redact().ok(event_id!("$redaction")).mock_once().mount().await;
        let own = TimelineEvent::from_plaintext(event.clone().cast_unchecked());
        let f = EventFactory::new().room(room.room_id()).sender(user_id!("@b:b.c"));
        let center = f.text_msg("center").event_id(event_id!("$center")).into_event();
        let context = match what {
            "before" => RoomContextResponseTemplate::new(center).events_before(vec![own]),
            "after" => RoomContextResponseTemplate::new(center).events_after(vec![own]),
            _ => RoomContextResponseTemplate::new(own),
        };
        mock.mock_room_event_context().ok(context).mount().await;
        let related =
            RoomRelationsResponseTemplate::default().events(vec![event.cast_unchecked()]);
        mock.mock_room_relations().ok(related).mount().await;
        for _ in 0..2 {
            if what == "relations" {
                let root = owned_event_id!("$center");
                let related = room.relations(root, RelationsOptions::default()).await.unwrap();
                assert!(related.chunk.is_empty());
            } else {
                let center = if what == "center" { "$own" } else { "$center" };
                let center = EventId::parse(center).unwrap();
                let context = room.event_with_context(&center, false, uint!(2), None).await;
                let context = context.unwrap();
                assert_eq!(context.event.is_none(), what == "center", "{what}");
                assert!(context.events_before.is_empty(), "{what}");
                assert!(context.events_after.is_empty(), "{what}");
            }
        }
        sleep(Duration::from_millis(300)).await;
        assert_eq!(redactions_of(&mock, "$own").await, 1, "{what}");
        assert_eq!(store.get_custom_value(b"dirac.taken_back").await.unwrap(), None, "{what}");
    }
}

/// Added for Dirac: a message taken back while it is being sent is not shown
/// again when its answer comes, before it is redacted.
#[async_test]
async fn test_what_was_taken_back_is_not_shown_once_it_is_answered() {
    let mock = MatrixMockServer::new().await;
    let client = mock.client_builder().build().await;
    let earlier = EventFactory::new().text_msg("earlier").sender(User::Alice);
    let update = JoinedRoomBuilder::new(room_id!("!a:b.c")).add_timeline_event(earlier);
    let room = mock.sync_room(&client, update).await;
    mock.mock_room_state_encryption().plain().mount().await;
    let slow = ResponseTemplate::new(200)
        .set_body_json(json!({ "event_id": "$own" }))
        .set_delay(Duration::from_millis(300));
    mock.mock_room_send().respond_with(slow).mock_once().mount().await;
    let never = ResponseTemplate::new(500).set_delay(Duration::from_secs(600));
    mock.mock_room_redact().respond_with(never).mount().await;

    let content = RoomMessageEventContent::text_plain("wrong room");
    let sent = room.send_queue().send(content.into()).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    assert!(sent.abort().await.unwrap());
    sleep(Duration::from_millis(500)).await;
    assert_eq!(redactions_of(&mock, "$own").await, 1);
    let (cache, _drop_handles) =
        client.event_cache().unwrap().room(room.room_id()).await.unwrap();
    assert_eq!(cache.subscribe().await.unwrap().0.len(), 1);
}

/// Added for Dirac: a message handed over again under the ID it was taken back
/// under is sent, also when the app closes right after that.
#[async_test]
async fn test_what_is_handed_over_again_is_not_taken_back_any_more() {
    let mock = MatrixMockServer::new().await;
    let store = MemoryStore::new().into_state_store();
    let (client, room, _) = started_with_one_taken_back(&mock, &store).await;
    client.send_queue().set_enabled(false).await;
    let content = Raw::new(&RoomMessageEventContent::text_plain("again")).unwrap();
    room.send_queue()
        .send_raw(content.cast_unchecked(), "m.room.message".to_owned())
        .with_transaction_id("a".into())
        .await
        .unwrap();
    assert_eq!(store.get_custom_value(b"dirac.taken_back").await.unwrap(), None);

    let next = client_on(&mock, &store, &Arc::new(MemoryMediaStore::new())).await;
    mock.mock_room_send().ok(event_id!("$again")).mock_once().mount().await;
    next.send_queue().set_enabled(true).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(events_sent(&mock).await.len(), 1);
}

/// Added for Dirac: a message taken back while it is being sent, and a reaction
/// to it, are not among what the queue shows: neither in this run nor at the
/// next start, before the queue has looked at them.
#[async_test]
async fn test_what_was_taken_back_while_it_was_sent_is_not_shown_again() {
    let store = MemoryStore::new().into_state_store();
    let media_store = Arc::new(MemoryMediaStore::new());
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = client_on(&mock, &store, &media_store).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_state_encryption().plain().mount().await;
    // Longer than the test takes.
    mock.mock_room_send()
        .respond_with(ResponseTemplate::new(500).set_delay(Duration::from_secs(600)))
        .mount()
        .await;

    let text = |body: &str| RoomMessageEventContent::text_plain(body).into();
    let queue = room.send_queue();
    let handle = queue.send(text("taken back")).await.unwrap();
    let kept = queue.send(text("kept")).await.unwrap().transaction_id().to_owned();
    handle.react("👍".to_owned()).await.unwrap().expect("reaction was queued");
    sleep(Duration::from_millis(300)).await;
    assert_eq!(events_sent(&mock).await.len(), 1, "it is being sent");
    assert_eq!(queue.subscribe().await.unwrap().0.len(), 3);
    assert!(handle.abort().await.unwrap());

    let shown = async |client: &Client| -> Vec<OwnedTransactionId> {
        let queue = client.get_room(room_id).unwrap().send_queue();
        let (echoes, _) = queue.subscribe().await.unwrap();
        echoes.into_iter().map(|echo| echo.transaction_id).collect()
    };
    assert_eq!(shown(&client).await, std::slice::from_ref(&kept));

    // What the first app holds is lost, but for its stores.
    let next = client_on(&mock, &store, &media_store).await;
    next.send_queue().set_enabled(false).await;
    assert_eq!(shown(&next).await, [kept]);
}

/// Added for Dirac: an event whose answer was lost, and that a sync brought, is
/// taken back while the queue is busy, with another message or with a new try
/// of it. The app ends before that is answered: it is redacted at the next
/// start.
#[async_test]
async fn test_an_event_taken_back_while_the_queue_is_busy_is_redacted_after_a_restart() {
    for busy_with_another in [true, false] {
        let store = MemoryStore::new().into_state_store();
        let media_store = Arc::new(MemoryMediaStore::new());
        let mock = MatrixMockServer::new().await;
        let room_id = room_id!("!a:b.c");
        let client = client_on(&mock, &store, &media_store).await;
        let room = mock.sync_joined_room(&client, room_id).await;
        mock.mock_room_state_encryption().plain().mount().await;
        mock.mock_room_send().error500().mock_once().mount().await;
        // Longer than the test takes: the app that ended hears no answer.
        mock.mock_room_send()
            .respond_with(ResponseTemplate::new(500).set_delay(Duration::from_secs(600)))
            .mount()
            .await;
        mock.mock_room_redact().ok(event_id!("$redaction")).expect(1).mount().await;

        let queue = room.send_queue();
        let reaction = Annotation::new(owned_event_id!("$1"), "👍".to_owned());
        let handle = queue.send(ReactionEventContent::new(reaction).into()).await.unwrap();
        let txn = handle.transaction_id().to_owned();
        sleep(Duration::from_millis(500)).await;
        if busy_with_another {
            queue.send(RoomMessageEventContent::text_plain("another").into()).await.unwrap();
        } else {
            queue.set_enabled(true);
        }
        sleep(Duration::from_millis(200)).await;
        let sent = events_sent(&mock).await;
        assert_eq!(sent.len(), 2, "it is busy");
        assert_eq!(sent[1].0 != txn.as_str(), busy_with_another);

        let factory = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
        let arrived = factory
            .reaction(event_id!("$1"), "👍")
            .event_id(event_id!("$own"))
            .unsigned_transaction_id(&txn);
        mock.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(arrived)).await;
        assert!(handle.abort_with_reason(Some("oops".to_owned())).await.unwrap());
        sleep(Duration::from_millis(200)).await;
        let redactions = async || {
            let requests = mock.server().received_requests().await.unwrap();
            let is_one = |request: &Request| request.url.path().contains("/redact/");
            requests.into_iter().filter(is_one).collect::<Vec<_>>()
        };
        assert!(redactions().await.is_empty(), "the queue is still busy");

        // What the first app holds is lost, but for its stores.
        let next = client_on(&mock, &store, &media_store).await;
        next.send_queue().set_enabled(true).await;
        sleep(Duration::from_millis(500)).await;
        let redactions = redactions().await;
        assert_eq!(redactions.len(), 1, "another: {busy_with_another}");
        assert!(redactions[0].url.path().contains("/redact/$own/"));
        assert_eq!(redactions[0].body_json::<serde_json::Value>().unwrap()["reason"], "oops");
        let (echoes, _) = next.get_room(room_id).unwrap().send_queue().subscribe().await.unwrap();
        assert!(!echoes.iter().any(|echo| echo.transaction_id == txn), "it is sent again");
    }
}

/// Added for Dirac: a message that never arrived is deleted after a failed
/// try: nothing goes out for it, whatever a sync brings.
#[async_test]
async fn test_a_deleted_message_that_never_arrived_sends_nothing() {
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = mock.client_builder().build().await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_state_encryption().plain().mount().await;
    mock.mock_room_send().error500().expect(1).mount().await;
    mock.mock_room_redact().ok(event_id!("$redaction")).expect(0).mount().await;

    let queue = room.send_queue();
    let text = RoomMessageEventContent::text_plain;
    let handle = queue.send(text("wrong room").into()).await.unwrap();
    sleep(Duration::from_millis(500)).await;
    assert!(handle.abort().await.unwrap());

    let mut updates = client.subscribe_to_room_updates(room_id);
    let factory = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
    let other = factory
        .text_msg("wrong room")
        .event_id(event_id!("$other"))
        .unsigned_transaction_id("another".into());
    mock.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(other)).await;
    assert_let!(Ok(RoomUpdate::Joined { updates, .. }) = updates.recv().await);
    assert_eq!(updates.timeline.events.len(), 1);
    queue.set_enabled(true);
    sleep(Duration::from_millis(500)).await;
    assert!(queue.subscribe().await.unwrap().0.is_empty());
}

/// Added for Dirac: a redaction that arrived, with its answer lost, is taken
/// back after a restart, as the app does with one that waited for long. A sync
/// brings it: it counts like any other, and is not redacted itself.
#[async_test]
async fn test_a_redaction_taken_back_that_arrived_is_let_through() {
    let store = MemoryStore::new().into_state_store();
    let media_store = Arc::new(MemoryMediaStore::new());
    let mock = MatrixMockServer::new().await;
    let room_id = room_id!("!a:b.c");
    let client = client_on(&mock, &store, &media_store).await;
    let room = mock.sync_joined_room(&client, room_id).await;
    mock.mock_room_redact().error500().mount().await;

    let queue = room.send_queue();
    queue.redact(owned_event_id!("$said"), None).await.unwrap();
    let (echoes, mut watch) = queue.subscribe().await.unwrap();
    let txn = echoes[0].transaction_id.clone();
    drop(echoes);
    let failed = async {
        while !matches!(watch.recv().await.unwrap(), RoomSendQueueUpdate::SendError { .. }) {}
    };
    timeout(Duration::from_secs(20), failed).await.expect("it was tried");
    drop((watch, queue, room, client));
    sleep(Duration::from_millis(300)).await;

    let client = client_on(&mock, &store, &media_store).await;
    client.send_queue().set_enabled(false).await;
    let queue = client.get_room(room_id).unwrap().send_queue();
    let (mut echoes, _) = queue.subscribe().await.unwrap();
    assert_let!(LocalEchoContent::Redaction { send_handle, .. } = echoes.remove(0).content);
    let tries = async || {
        let requests = mock.server().received_requests().await.unwrap();
        requests.iter().filter(|request| request.url.path().contains("/redact/")).count()
    };
    let tried = tries().await;
    assert!(send_handle.abort().await.unwrap());

    let mut updates = client.subscribe_to_room_updates(room_id);
    let factory = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
    let redaction = factory
        .redaction(event_id!("$said"))
        .event_id(event_id!("$redaction"))
        .unsigned_transaction_id(&txn);
    mock.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(redaction)).await;
    assert_let!(Ok(RoomUpdate::Joined { updates, .. }) = updates.recv().await);
    assert_eq!(updates.timeline.events.len(), 1);
    client.send_queue().set_enabled(true).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(tries().await, tried);
    assert!(queue.subscribe().await.unwrap().0.is_empty());
}
