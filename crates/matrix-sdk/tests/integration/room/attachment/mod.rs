// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
use std::time::Duration;

use eyeball::SharedObservable;
use matrix_sdk::{
    TransmissionProgress,
    attachment::{AttachmentConfig, AttachmentInfo, BaseImageInfo, BaseVideoInfo, Thumbnail},
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    media::{MediaFormat, MediaRequestParameters, MediaThumbnailSettings},
    room::reply::{EnforceThread, Reply},
    store::RoomLoadSettings,
    test_utils::{
        client::{mock_session_meta, mock_session_tokens_with_refresh},
        mocks::MatrixMockServer,
    },
};
use matrix_sdk_test::{User, async_test, event_factory::EventFactory};
use ruma::{
    event_id,
    events::{
        Mentions,
        room::{
            MediaSource,
            message::{AddMentions, ReplyWithinThread, TextMessageEventContent},
        },
    },
    mxc_uri, owned_mxc_uri, room_id, uint,
};
use serde_json::json;
use wiremock::{
    Mock, Request, ResponseTemplate,
    matchers::{method, path},
};

#[async_test]
async fn test_room_attachment_send() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "info": {
                "mimetype": "image/jpeg",
            }
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let response = room
        .send_attachment(
            "image",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new(),
        )
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id);
}

#[cfg(feature = "e2e-encryption")]
#[async_test]
async fn test_room_attachment_send_in_encrypted_room_has_binary_mime_type() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");

    mock.mock_room_send().ok(expected_event_id).mock_once().mount().await;

    mock.mock_upload()
        .expect_mime_type("application/octet-stream")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .up_to_n_times(2)
        .mount()
        .await;

    // Needed for the message to be sent in an encrypted room
    mock.mock_get_members().ok(Vec::new()).mock_once().mount().await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().encrypted().mount().await;

    let response = room
        .send_attachment(
            "image",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new(),
        )
        .await
        .expect("Failed to send attachment");

    assert_eq!(expected_event_id, response.event_id);
}

#[async_test]
async fn test_room_attachment_send_info() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");
    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "info": {
                "mimetype": "image/jpeg",
                "h": 600,
                "w": 800,
            }
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let config = AttachmentConfig::new()
        .info(AttachmentInfo::Image(BaseImageInfo {
            height: Some(uint!(600)),
            width: Some(uint!(800)),
            ..Default::default()
        }))
        .caption(Some(TextMessageEventContent::plain("image caption")));

    let response = room
        .send_attachment("image.jpg", &mime::IMAGE_JPEG, b"Hello world".to_vec(), config)
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id)
}

#[async_test]
async fn test_room_attachment_send_wrong_info() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    // Note: this mock is NOT called because the height and width are lost,
    // because we're trying to send the attachment as an image, while we provide
    // a `VideoInfo`.
    //
    // So long for static typing.

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "info": {
                "mimetype": "image/jpeg",
                "h": 600,
                "w": 800,
            }
        }))
        .ok(event_id!("$unused"))
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/yo"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    // Here, using `AttachmentInfo::Video`…
    let config = AttachmentConfig::new()
        .info(AttachmentInfo::Video(BaseVideoInfo {
            height: Some(uint!(600)),
            width: Some(uint!(800)),
            duration: Some(Duration::from_millis(3600)),
            ..Default::default()
        }))
        .caption(Some(TextMessageEventContent::plain("image caption")));

    // But here, using `image/jpeg`.
    let response =
        room.send_attachment("image.jpg", &mime::IMAGE_JPEG, b"Hello world".to_vec(), config).await;

    // In the real-world, this would lead to the size information getting lost,
    // instead of an error during upload. …Is this test any useful?
    response.unwrap_err();
}

#[async_test]
async fn test_room_attachment_send_info_thumbnail() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let media_mxc = owned_mxc_uri!("mxc://example.com/media");
    let thumbnail_mxc = owned_mxc_uri!("mxc://example.com/thumbnail");

    let expected_event_id = event_id!("$h29iv0s8:example.com");

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "info": {
                "mimetype": "image/jpeg",
                "h": 600,
                "w": 800,
                "thumbnail_info": {
                    "h": 360,
                    "w": 480,
                    "mimetype":"image/jpeg",
                    "size": 3600,
                },
                "thumbnail_url": thumbnail_mxc,
            }
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    // First request to /upload: return the thumbnail MXC.
    mock.mock_upload().expect_mime_type("image/jpeg").ok(&thumbnail_mxc).mock_once().mount().await;

    // Second request: return the media MXC.
    mock.mock_upload().expect_mime_type("image/jpeg").ok(&media_mxc).mock_once().mount().await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    // Preconditions: nothing is found in the cache.
    let media_request =
        MediaRequestParameters { source: MediaSource::Plain(media_mxc), format: MediaFormat::File };
    let thumbnail_request = MediaRequestParameters {
        source: MediaSource::Plain(thumbnail_mxc.clone()),
        format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(uint!(480), uint!(360))),
    };

    let _ = client.media().get_media_content(&media_request, true).await.unwrap_err();
    let _ = client.media().get_media_content(&thumbnail_request, true).await.unwrap_err();

    // Send the attachment with a thumbnail.
    let config = AttachmentConfig::new()
        .thumbnail(Some(Thumbnail {
            data: b"Thumbnail".to_vec(),
            content_type: mime::IMAGE_JPEG,
            height: uint!(360),
            width: uint!(480),
            size: uint!(3600),
        }))
        .info(AttachmentInfo::Image(BaseImageInfo {
            height: Some(uint!(600)),
            width: Some(uint!(800)),
            ..Default::default()
        }));

    let response = room
        .send_attachment("image", &mime::IMAGE_JPEG, b"Hello world".to_vec(), config)
        .store_in_cache()
        .await
        .unwrap();

    // The event was sent.
    assert_eq!(response.event_id, expected_event_id);

    // The media is immediately cached in the cache store, so we don't need to
    // set up another mock endpoint for getting the media.
    let reloaded = client.media().get_media_content(&media_request, true).await.unwrap();
    assert_eq!(reloaded, b"Hello world");

    // The thumbnail is cached with sensible defaults.
    let reloaded = client.media().get_media_content(&thumbnail_request, true).await.unwrap();
    assert_eq!(reloaded, b"Thumbnail");

    // The thumbnail can't be retrieved as a file.
    let _ = client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: MediaSource::Plain(thumbnail_mxc.clone()),
                format: MediaFormat::File,
            },
            true,
        )
        .await
        .unwrap_err();

    // But it is not found when requesting it as a thumbnail with a different
    // size.
    let thumbnail_request = MediaRequestParameters {
        source: MediaSource::Plain(thumbnail_mxc),
        format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(uint!(42), uint!(1337))),
    };
    let _ = client.media().get_media_content(&thumbnail_request, true).await.unwrap_err();
}

#[async_test]
async fn test_room_attachment_send_mentions() {
    let mock = MatrixMockServer::new().await;
    let mentioned = User::Alice;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "m.mentions": {
                "user_ids": [mentioned],
            }
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let response = room
        .send_attachment(
            "image",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new().mentions(Some(Mentions::with_user_ids([mentioned.into()]))),
        )
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id);
}

#[async_test]
async fn test_room_attachment_reply_outside_thread() {
    let mock = MatrixMockServer::new().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");
    let replied_to_event_id = event_id!("$foo:bar.com");

    mock.mock_authenticated_media_config().ok_default().mount().await;

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "m.relates_to": {
                "m.in_reply_to": {
                    "event_id": replied_to_event_id
                },
            }
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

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

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let response = room
        .send_attachment(
            "image",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new()
                .mentions(Some(Mentions::with_user_ids([User::Bob.into()])))
                .reply(Some(Reply {
                    event_id: replied_to_event_id.into(),
                    enforce_thread: EnforceThread::Unthreaded,
                    add_mentions: AddMentions::Yes,
                })),
        )
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id);
}

#[async_test]
async fn test_room_attachment_start_thread() {
    let mock = MatrixMockServer::new().await;
    let mentioned = User::Alice;

    let expected_event_id = event_id!("$h29iv0s8:example.com");
    let replied_to_event_id = event_id!("$foo:bar.com");

    mock.mock_authenticated_media_config().ok_default().mount().await;

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "m.relates_to": {
                "rel_type": "m.thread",
                "event_id": replied_to_event_id,
                "m.in_reply_to": {
                    "event_id": replied_to_event_id
                },
                "is_falling_back": true
            },
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    let f = EventFactory::new();
    mock.mock_room_event()
        .match_event_id()
        .ok(f
            .text_msg("Send me your attachments")
            .sender(mentioned)
            .event_id(replied_to_event_id)
            .into())
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let response = room
        .send_attachment(
            "image",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new()
                .mentions(Some(Mentions::with_user_ids([mentioned.into()])))
                .reply(Some(Reply {
                    event_id: replied_to_event_id.into(),
                    enforce_thread: EnforceThread::Threaded(ReplyWithinThread::No),
                    add_mentions: AddMentions::Yes,
                })),
        )
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id);
}

#[async_test]
async fn test_room_attachment_reply_on_thread_as_reply() {
    let mock = MatrixMockServer::new().await;
    let mentioned = User::Alice;

    let expected_event_id = event_id!("$h29iv0s8:example.com");
    let thread_root_event_id = event_id!("$bar:foo.com");
    let replied_to_event_id = event_id!("$foo:bar.com");

    mock.mock_authenticated_media_config().ok_default().mount().await;

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "m.relates_to": {
                "rel_type": "m.thread",
                "event_id": thread_root_event_id,
                "m.in_reply_to": {
                    "event_id": replied_to_event_id
                },
            },
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    let f = EventFactory::new();
    mock.mock_room_event()
        .match_event_id()
        .ok(f
            .text_msg("Send me your attachments")
            .sender(mentioned)
            .event_id(replied_to_event_id)
            .in_thread(thread_root_event_id, thread_root_event_id)
            .into())
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let response = room
        .send_attachment(
            "image",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new()
                .mentions(Some(Mentions::with_user_ids([mentioned.into()])))
                .reply(Some(Reply {
                    event_id: replied_to_event_id.into(),
                    enforce_thread: EnforceThread::Threaded(ReplyWithinThread::Yes),
                    add_mentions: AddMentions::Yes,
                })),
        )
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id);
}

#[async_test]
async fn test_room_attachment_reply_forwarding_thread() {
    let mock = MatrixMockServer::new().await;
    let mentioned = User::Alice;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");
    let thread_root_event_id = event_id!("$bar:foo.com");
    let replied_to_event_id = event_id!("$foo:bar.com");

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "m.relates_to": {
                "rel_type": "m.thread",
                "event_id": thread_root_event_id,
                "m.in_reply_to": {
                    "event_id": replied_to_event_id
                },
                "is_falling_back": true
            },
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    let f = EventFactory::new();
    mock.mock_room_event()
        .match_event_id()
        .ok(f
            .text_msg("Send me your attachments")
            .sender(mentioned)
            .event_id(replied_to_event_id)
            .in_thread(thread_root_event_id, thread_root_event_id)
            .into())
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let response = room
        .send_attachment(
            "image",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new()
                .mentions(Some(Mentions::with_user_ids([mentioned.into()])))
                .reply(Some(Reply {
                    event_id: replied_to_event_id.into(),
                    enforce_thread: EnforceThread::MaybeThreaded,
                    add_mentions: AddMentions::Yes,
                })),
        )
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id);
}

#[async_test]
async fn test_room_attachment_send_is_animated() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");
    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "info": {
                "mimetype": "image/jpeg",
                "h": 600,
                "w": 800,
                "is_animated": false,
            }
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let config = AttachmentConfig::new()
        .info(AttachmentInfo::Image(BaseImageInfo {
            height: Some(uint!(600)),
            width: Some(uint!(800)),
            is_animated: Some(false),
            ..Default::default()
        }))
        .caption(Some(TextMessageEventContent::plain("image caption")));

    let response = room
        .send_attachment("image.jpg", &mime::IMAGE_JPEG, b"Hello world".to_vec(), config)
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id)
}

#[async_test]
#[cfg(feature = "unstable-msc4546")]
async fn test_room_attachment_send_circle_video() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");

    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "msgtype": "m.video",
            "org.interferolog.circle": true,
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("video/mp4")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let config = AttachmentConfig::new()
        .info(AttachmentInfo::Video(BaseVideoInfo { circle: true, ..Default::default() }));

    let video_mp4: mime::Mime = "video/mp4".parse().unwrap();
    let response = room
        .send_attachment("circle.mp4", &video_mp4, b"Hello world".to_vec(), config)
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id);
}

#[async_test]
async fn test_room_upload_attachment_without_sending() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;
    // The file is uploaded, and nothing is sent.
    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;
    mock.mock_room_send().ok(event_id!("$unexpected")).never().mount().await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let config = AttachmentConfig::new()
        .caption(Some(TextMessageEventContent::plain("a caption")))
        .extra_content(Some(serde_json::Map::from_iter([
            ("com.example.custom".to_owned(), "custom value".into()),
            ("msgtype".to_owned(), "com.example.overridden".into()),
        ])));
    let progress = SharedObservable::new(TransmissionProgress::default());
    // The client only counts bytes for an observable that is watched.
    let _watch_progress = progress.subscribe();
    let content = room
        .upload_attachment(
            "image.jpg",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            config,
            progress.clone(),
        )
        .await
        .unwrap();

    let content = serde_json::from_str::<serde_json::Value>(content.json().get()).unwrap();
    assert_eq!(content["msgtype"], "m.image");
    assert_eq!(content["url"], "mxc://example.com/AQwafuaFswefuhsfAFAgsw");
    assert_eq!(content["filename"], "image.jpg");
    assert_eq!(content["body"], "a caption");
    assert_eq!(content["com.example.custom"], "custom value");
    // The progress reached the whole file.
    let progress = progress.get();
    assert_eq!(progress.current, progress.total);
    assert!(progress.total > 0);
}

#[cfg(feature = "e2e-encryption")]
#[async_test]
async fn test_room_upload_attachment_encrypts_in_an_encrypted_room() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_upload()
        .expect_mime_type("application/octet-stream")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;
    mock.mock_room_send().ok(event_id!("$unexpected")).never().mount().await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().encrypted().mount().await;

    let content = room
        .upload_attachment(
            "image.jpg",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new(),
            Default::default(),
        )
        .await
        .unwrap();

    let content = serde_json::from_str::<serde_json::Value>(content.json().get()).unwrap();
    assert!(content.get("url").is_none());
    assert_eq!(content["file"]["url"], "mxc://example.com/AQwafuaFswefuhsfAFAgsw");
    assert!(content["file"]["key"].is_object());
}

// Changed for Dirac: a room that turned encryption on while this device was
// away gets the file encrypted, also before sync has told.
#[cfg(feature = "e2e-encryption")]
#[async_test]
async fn test_room_upload_attachment_asks_whether_the_room_turned_encryption_on() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;
    let uploaded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let uploaded_clone = uploaded.clone();
    mock.mock_upload()
        .expect_mime_type("application/octet-stream")
        .respond_with(move |req: &wiremock::Request| {
            uploaded_clone.lock().unwrap().push(req.body.clone());
            wiremock::ResponseTemplate::new(200)
                .set_body_json(json!({ "content_uri": "mxc://example.com/AQwafuaFswefuhsfAFAgsw" }))
        })
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;

    // The store knows the room as unencrypted.
    {
        let _plain = mock.mock_room_state_encryption().plain().mount_as_scoped().await;
        room.request_encryption_state().await.unwrap();
    }
    assert!(!room.latest_encryption_state().await.unwrap().is_encrypted());

    // While this device was away, the room turned encryption on; sync has not
    // told yet.
    mock.mock_room_state_encryption().encrypted().mount().await;

    let content = room
        .upload_attachment(
            "image.jpg",
            &mime::IMAGE_JPEG,
            b"Hello world".to_vec(),
            AttachmentConfig::new(),
            Default::default(),
        )
        .await
        .unwrap();

    // What went up is encrypted, and the event says how to decrypt it.
    let uploaded = uploaded.lock().unwrap().clone();
    assert_eq!(uploaded.len(), 1);
    assert_ne!(uploaded[0], b"Hello world".to_vec());
    let content = serde_json::from_str::<serde_json::Value>(content.json().get()).unwrap();
    assert!(content.get("url").is_none());
    assert_eq!(content["file"]["url"], "mxc://example.com/AQwafuaFswefuhsfAFAgsw");
    assert!(content["file"]["key"].is_object());
    // The store knows now.
    assert!(room.latest_encryption_state().await.unwrap().is_encrypted());
}

// Changed for Dirac: the public way of sending an attachment asks too: a room
// only a sync called unencrypted gets its file and thumbnail encrypted.
#[cfg(feature = "e2e-encryption")]
#[async_test]
async fn test_room_send_attachment_asks_whether_the_room_is_encrypted() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;
    let uploaded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let uploaded_clone = uploaded.clone();
    mock.mock_upload()
        .respond_with(move |req: &wiremock::Request| {
            uploaded_clone.lock().unwrap().push(req.body.clone());
            wiremock::ResponseTemplate::new(200)
                .set_body_json(json!({ "content_uri": "mxc://example.com/AQwafuaFswefuhsfAFAgsw" }))
        })
        .expect(2)
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    {
        let _plain = mock.mock_room_state_encryption().plain().mount_as_scoped().await;
        room.request_encryption_state().await.unwrap();
    }
    // The room turned encryption on; sync has not told yet.
    mock.mock_room_state_encryption().encrypted().mount().await;

    let config = AttachmentConfig::new().thumbnail(Some(Thumbnail {
        data: b"a small picture".to_vec(),
        content_type: mime::IMAGE_JPEG,
        height: uint!(10),
        width: uint!(10),
        size: uint!(15),
    }));
    // Sending the event itself needs more than this mock answers; what went
    // up is what counts here.
    let _ =
        room.send_attachment("image.jpg", &mime::IMAGE_JPEG, b"Hello world".to_vec(), config).await;

    let uploaded = uploaded.lock().unwrap().clone();
    assert_eq!(uploaded.len(), 2, "the file and its thumbnail");
    assert!(uploaded.iter().all(|body| body != b"Hello world" && body != b"a small picture"));
}

// Changed for Dirac: when the homeserver cannot say whether the room turned
// encryption on, nothing goes up.
#[cfg(feature = "e2e-encryption")]
#[async_test]
async fn test_room_upload_attachment_waits_when_the_encryption_state_is_unknown() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://example.com/unexpected")).never().mount().await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    {
        let _plain = mock.mock_room_state_encryption().plain().mount_as_scoped().await;
        room.request_encryption_state().await.unwrap();
    }
    mock.mock_room_state_encryption().error500().mount().await;

    room.upload_attachment(
        "image.jpg",
        &mime::IMAGE_JPEG,
        b"Hello world".to_vec(),
        AttachmentConfig::new(),
        Default::default(),
    )
    .await
    .unwrap_err();
}

// Changed for Dirac: an upload whose caller retries it is tried once, also by
// a client that retries requests: one budget, not two.
#[async_test]
async fn test_room_upload_attachment_is_tried_once() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;
    mock.mock_upload().error500().mock_once().mount().await;
    mock.mock_upload().ok(mxc_uri!("mxc://example.com/retried")).expect(0).mount().await;

    let client = mock
        .client_builder()
        .on_builder(|builder| builder.request_config(RequestConfig::short_retry()))
        .build()
        .await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    room.upload_attachment(
        "image.jpg",
        &mime::IMAGE_JPEG,
        b"Hello world".to_vec(),
        AttachmentConfig::new(),
        Default::default(),
    )
    .await
    .unwrap_err();
}

#[async_test]
async fn test_room_attachment_send_extra_content() {
    let mock = MatrixMockServer::new().await;

    mock.mock_authenticated_media_config().ok_default().mount().await;

    let expected_event_id = event_id!("$h29iv0s8:example.com");

    // The custom field must be present on the sent event, while the extra field
    // colliding with a real event field must have been ignored.
    mock.mock_room_send()
        .body_matches_partial_json(json!({
            "msgtype": "m.image",
            "com.example.custom": "custom value",
        }))
        .ok(expected_event_id)
        .mock_once()
        .mount()
        .await;

    mock.mock_upload()
        .expect_mime_type("image/jpeg")
        .ok(mxc_uri!("mxc://example.com/AQwafuaFswefuhsfAFAgsw"))
        .mock_once()
        .mount()
        .await;

    let client = mock.client_builder().build().await;
    let room = mock.sync_default_joined_room(&client).await;
    mock.mock_room_state_encryption().plain().mount().await;

    let config = AttachmentConfig::new().extra_content(Some(serde_json::Map::from_iter([
        ("com.example.custom".to_owned(), "custom value".into()),
        // The event's own fields take precedence over extra fields.
        ("msgtype".to_owned(), "com.example.overridden".into()),
    ])));

    let response = room
        .send_attachment("image", &mime::IMAGE_JPEG, b"Hello world".to_vec(), config)
        .await
        .unwrap();

    assert_eq!(expected_event_id, response.event_id);
}

// Added for Dirac: a file refused with an access token that is new by then, or
// for a moment, goes up again by itself, and its thumbnail does not. One
// refused for longer than that is told at once.
#[async_test]
async fn test_a_file_refused_for_now_keeps_its_thumbnail() {
    for (status, answer, goes) in [
        (401, json!({ "errcode": "M_UNKNOWN_TOKEN", "error": "old", "soft_logout": true }), true),
        (429, json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "", "retry_after_ms": 1000 }), true),
        (
            429,
            json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "", "retry_after_ms": 130_000 }),
            false,
        ),
    ] {
        let mock = MatrixMockServer::new().await;
        let client = mock
            .client_builder()
            .unlogged()
            .on_builder(|builder| {
                builder.handle_refresh_tokens().request_config(RequestConfig::new())
            })
            .build()
            .await;
        let tokens = mock_session_tokens_with_refresh();
        client
            .matrix_auth()
            .restore_session(
                MatrixSession { meta: mock_session_meta(), tokens },
                RoomLoadSettings::default(),
            )
            .await
            .unwrap();
        let room = mock.sync_joined_room(&client, room_id!("!a:b.c")).await;
        mock.mock_authenticated_media_config().expect_any_access_token().ok_default().mount().await;
        mock.mock_room_state_encryption().expect_any_access_token().plain().mount().await;
        Mock::given(method("POST"))
            .and(path("/_matrix/client/v3/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "access_token": "5" })))
            .mount(mock.server())
            .await;
        // The second upload, the file, is refused once.
        let uploads = std::sync::atomic::AtomicUsize::new(0);
        mock.mock_upload()
            .expect_any_access_token()
            .respond_with(move |_: &Request| {
                match uploads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                    1 => ResponseTemplate::new(status).set_body_json(&answer),
                    n => ResponseTemplate::new(200)
                        .set_body_json(json!({ "content_uri": format!("mxc://b.c/{n}") })),
                }
            })
            .expect(if goes { 3 } else { 2 })
            .mount()
            .await;
        mock.mock_room_send().expect_any_access_token().ok(event_id!("$1")).mount().await;
        let config = AttachmentConfig::new().thumbnail(Some(Thumbnail {
            data: b"a small picture".to_vec(),
            content_type: mime::IMAGE_JPEG,
            height: uint!(10),
            width: uint!(10),
            size: uint!(15),
        }));
        let sent = room
            .send_attachment("picture.jpg", &mime::IMAGE_JPEG, b"a picture".to_vec(), config)
            .await;
        assert_eq!(sent.is_ok(), goes, "{sent:?}");
    }
}
