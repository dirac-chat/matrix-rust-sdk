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
    assert_matches, collections::BTreeMap, iter, ops::Not, pin::pin, sync::Arc, time::Duration,
};

use futures_util::{FutureExt, StreamExt};
use itertools::Itertools;
use matrix_sdk_common::{
    deserialized_responses::{
        AlgorithmInfo, ProcessedToDeviceEvent, UnableToDecryptInfo, UnableToDecryptReason,
        UnsignedDecryptionResult, UnsignedEventLocation, VerificationLevel, VerificationState,
        WithheldCode,
    },
    executor::spawn,
};
use matrix_sdk_test::{
    async_test, message_like_event_content, ruma_response_from_json,
    test_json::{
        self,
        keys_query_sets::{KeyQueryResponseTemplate, KeyQueryResponseTemplateDeviceOptions},
    },
};
#[cfg(feature = "experimental-encrypted-state-events")]
use ruma::events::{
    StateEvent,
    room::topic::{OriginalRoomTopicEvent, RoomTopicEventContent},
};
use ruma::{
    DeviceId, DeviceKeyAlgorithm, DeviceKeyId, MilliSecondsSinceUnixEpoch, OneTimeKeyAlgorithm,
    RoomId, TransactionId, UserId,
    api::client::{
        keys::{get_keys, get_keys::v3::Response as KeysQueryResponse, upload_keys},
        sync::sync_events::DeviceLists,
    },
    device_id,
    events::{
        AnyMessageLikeEvent, AnyMessageLikeEventContent, AnySyncMessageLikeEvent, AnyTimelineEvent,
        AnyToDeviceEvent, MessageLikeEvent, OriginalMessageLikeEvent, ToDeviceEventType,
        room::message::{
            AddMentions, MessageType, Relation, ReplyWithinThread, RoomMessageEventContent,
        },
    },
    owned_room_id, room_id,
    serde::Raw,
    uint, user_id,
};
use serde::Deserialize;
use serde_json::json;
use strass::assert_let;
use vodozemac::{
    Ed25519PublicKey, Ed25519SecretKey,
    megolm::{GroupSession, SessionConfig},
};

use super::CrossSigningBootstrapRequests;
use crate::{
    Account, DecryptionSettings, Device, DeviceData, EncryptionSettings, LocalTrust, MegolmError,
    NoAppDataKey, OlmError, OlmMachineBuilder, RoomEventDecryptionResult, TrustRequirement,
    error::{EventError, OlmResult},
    machine::{
        EncryptionSyncChanges, OlmMachine,
        test_helpers::{
            bootstrap_requests_to_keys_query_response, get_machine_after_query_test_helper,
            get_machine_pair_with_session, get_machine_pair_with_session_using_store,
            get_machine_pair_with_setup_sessions_test_helper, get_prepared_machine_test_helper,
            receive_encrypted_to_device_test_helper,
        },
    },
    olm::{BackedUpRoomKey, ExportedRoomKey, SenderData, VerifyJson},
    session_manager::CollectStrategy,
    store::{
        CryptoStore, MemoryStore,
        types::{
            BackupDecryptionKey, Changes, CrossSigningKeyExport, DeviceChanges, PendingChanges,
            RoomKeyInfo,
        },
    },
    types::{
        DeviceKeys, SignedKey, SigningKeys,
        events::{
            ToDeviceEvent,
            room::encrypted::{EncryptedToDeviceEvent, ToDeviceEncryptedEventContent},
            room_key_withheld::{MegolmV1AesSha2WithheldContent, RoomKeyWithheldContent},
        },
        requests::{AnyOutgoingRequest, OutgoingRequest, ToDeviceRequest},
    },
    utilities::json_convert,
    verification::tests::bob_id,
};

mod decryption_verification_state;
mod interactive_verification;
mod megolm_sender_data;
mod olm_encryption;
mod room_settings;
mod send_encrypted_to_device;

fn alice_id() -> &'static UserId {
    user_id!("@alice:example.org")
}

fn alice_device_id() -> &'static DeviceId {
    device_id!("JLAFKJWSCS")
}

fn bob_device_id() -> &'static DeviceId {
    device_id!("NTHHPZDPRN")
}

fn user_id() -> &'static UserId {
    user_id!("@bob:example.com")
}

fn keys_upload_response() -> upload_keys::v3::Response {
    let json = &test_json::KEYS_UPLOAD;
    ruma_response_from_json(json)
}

fn keys_query_response() -> get_keys::v3::Response {
    let json = &test_json::KEYS_QUERY;
    ruma_response_from_json(json)
}

pub fn to_device_requests_to_content(
    requests: Vec<Arc<ToDeviceRequest>>,
) -> ToDeviceEncryptedEventContent {
    let to_device_request = &requests[0];
    assert_eq!(to_device_request.event_type, ToDeviceEventType::RoomEncrypted);

    to_device_request
        .messages
        .values()
        .next()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .deserialize_as_unchecked()
        .unwrap()
}

#[async_test]
async fn test_create_olm_machine() {
    let test_start_ts = MilliSecondsSinceUnixEpoch::now();
    let machine = OlmMachine::new(user_id(), alice_device_id()).await;

    let device_creation_time = machine.device_creation_time();
    assert!(device_creation_time <= MilliSecondsSinceUnixEpoch::now());
    assert!(device_creation_time >= test_start_ts);

    let cache = machine.store().cache().await.unwrap();
    let account = cache.account().await.unwrap();
    assert!(!account.shared());

    let own_device = machine
        .get_device(machine.user_id(), machine.device_id(), None)
        .await
        .unwrap()
        .expect("We should always have our own device in the store");

    assert!(own_device.is_locally_trusted(), "Our own device should always be locally trusted");
}

#[async_test]
async fn test_generate_one_time_keys() {
    let machine = OlmMachine::new(user_id(), alice_device_id()).await;

    machine
        .store()
        .with_transaction(async |tr| {
            let account = tr.account().await.unwrap();
            assert!(account.generate_one_time_keys_if_needed().is_some());
            Ok(())
        })
        .await
        .unwrap();

    let mut response = keys_upload_response();

    machine.receive_keys_upload_response(&response).await.unwrap();

    machine
        .store()
        .with_transaction(async |tr| {
            let account = tr.account().await.unwrap();
            assert!(account.generate_one_time_keys_if_needed().is_some());
            Ok(())
        })
        .await
        .unwrap();

    response.one_time_key_counts.insert(OneTimeKeyAlgorithm::SignedCurve25519, uint!(50));

    machine.receive_keys_upload_response(&response).await.unwrap();

    machine
        .store()
        .with_transaction(async |tr| {
            let account = tr.account().await.unwrap();
            assert!(account.generate_one_time_keys_if_needed().is_none());

            Ok(())
        })
        .await
        .unwrap();
}

#[async_test]
async fn test_device_key_signing() {
    let machine = OlmMachine::new(user_id(), alice_device_id()).await;

    let (device_keys, identity_keys) = {
        let cache = machine.store().cache().await.unwrap();
        let account = cache.account().await.unwrap();
        let device_keys = account.device_keys();
        let identity_keys = account.identity_keys();
        (device_keys, identity_keys)
    };

    let ed25519_key = identity_keys.ed25519;

    let ret = ed25519_key.verify_json(
        machine.user_id(),
        &DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, machine.device_id()),
        &device_keys,
    );
    ret.unwrap();
}

#[async_test]
async fn test_session_invalidation() {
    let machine = OlmMachine::new(user_id(), alice_device_id()).await;
    let room_id = room_id!("!test:example.org");

    machine.create_outbound_group_session_with_defaults_test_helper(room_id).await.unwrap();
    assert!(machine.inner.group_session_manager.get_outbound_group_session(room_id).is_some());

    machine.discard_room_key(room_id).await.unwrap();

    assert!(
        machine
            .inner
            .group_session_manager
            .get_outbound_group_session(room_id)
            .unwrap()
            .invalidated()
    );
}

#[test]
fn test_invalid_signature() {
    let account = Account::with_device_id(user_id(), alice_device_id());

    let device_keys = account.device_keys();

    let key = Ed25519PublicKey::from_slice(&[0u8; 32]).unwrap();

    let ret = key.verify_json(
        account.user_id(),
        &DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, account.device_id()),
        &device_keys,
    );
    ret.unwrap_err();
}

#[test]
fn test_one_time_key_signing() {
    let mut account = Account::with_device_id(user_id(), alice_device_id());
    account.update_uploaded_key_count(49);
    account.generate_one_time_keys_if_needed();

    let mut one_time_keys = account.signed_one_time_keys();
    let ed25519_key = account.identity_keys().ed25519;

    let one_time_key: SignedKey = one_time_keys
        .values_mut()
        .next()
        .expect("One time keys should be generated")
        .deserialize_as_unchecked()
        .unwrap();

    ed25519_key
        .verify_json(
            account.user_id(),
            &DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, account.device_id()),
            &one_time_key,
        )
        .expect("One-time key has been signed successfully");
}

/// The first sync is answered while the first upload is under way: the
/// homeserver gets the fallback key all the same, once.
#[async_test]
async fn test_a_sync_during_the_first_upload_loses_no_fallback_key() {
    let machine = OlmMachine::new(user_id(), alice_device_id()).await;
    let settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
    let sync = async |count: u8, unused: &[OneTimeKeyAlgorithm]| {
        let changes = EncryptionSyncChanges {
            to_device_events: Vec::new(),
            changed_devices: &Default::default(),
            one_time_keys_counts: &BTreeMap::from([(
                OneTimeKeyAlgorithm::SignedCurve25519,
                count.into(),
            )]),
            unused_fallback_keys: Some(unused),
            next_batch_token: None,
        };
        machine.receive_sync_changes_msc4186(changes, &settings).await.unwrap();
    };
    let upload = async || {
        let requests = machine.outgoing_requests().await.unwrap();
        requests.into_iter().find_map(|request| match request.request() {
            AnyOutgoingRequest::KeysUpload(upload) => {
                Some((request.request_id().to_owned(), upload.clone()))
            }
            _ => None,
        })
    };

    let (request_id, first) = upload().await.expect("the first upload");
    assert!(first.device_keys.is_some());
    sync(0, &[]).await;
    let mut answer = keys_upload_response();
    answer.one_time_key_counts.insert(OneTimeKeyAlgorithm::SignedCurve25519, uint!(50));
    machine.mark_request_as_sent(&request_id, &answer).await.unwrap();

    let mut uploaded = first.fallback_keys.len();
    for unused in [&[OneTimeKeyAlgorithm::SignedCurve25519][..], &[]] {
        sync(50, unused).await;
        if let Some((request_id, more)) = upload().await {
            uploaded += more.fallback_keys.len();
            machine.mark_request_as_sent(&request_id, &answer).await.unwrap();
        }
    }
    assert_eq!(uploaded, 1);
}

/// A homeserver that leaves out the count where no one-time keys are left gets
/// new ones; it is asked once, and one that never tells a count gets no more.
#[async_test]
async fn test_a_count_left_out_is_asked_for_once() {
    let store = Arc::new(MemoryStore::new());
    let machine = async || {
        OlmMachineBuilder::new(user_id(), alice_device_id())
            .with_crypto_store(store.clone())
            .build()
            .await
            .unwrap()
    };
    // The one-time keys that the machine uploads, each upload answered with the
    // next of `counts`, until nothing more is to be uploaded.
    let uploads = async |machine: &OlmMachine, counts: &[Option<u8>]| {
        let (mut uploads, mut counts) = (Vec::new(), counts.iter());
        loop {
            let requests = machine.outgoing_requests().await.unwrap();
            let Some((id, keys)) = requests.iter().find_map(|request| match request.request() {
                AnyOutgoingRequest::KeysUpload(upload) => {
                    Some((request.request_id(), upload.one_time_keys.len()))
                }
                _ => None,
            }) else {
                assert_eq!(counts.next(), None);
                return uploads;
            };
            uploads.push(keys);
            let mut answer = keys_upload_response();
            answer.one_time_key_counts.clear();
            if let Some(count) = counts.next().expect("an upload too many") {
                let algorithm = OneTimeKeyAlgorithm::SignedCurve25519;
                answer.one_time_key_counts.insert(algorithm, (*count).into());
            }
            machine.mark_request_as_sent(id, &answer).await.unwrap();
        }
    };

    let is_upload =
        |request: &OutgoingRequest| matches!(request.request(), AnyOutgoingRequest::KeysUpload(_));

    let first = machine().await;
    // Its first keys are not there yet.
    first.one_time_key_count_left_out().await.unwrap();
    assert_eq!(uploads(&first, &[Some(50)]).await, [50]);
    // It has some after all.
    first.one_time_key_count_left_out().await.unwrap();
    assert_eq!(uploads(&first, &[Some(50)]).await, [0]);
    first.one_time_key_count_left_out().await.unwrap();
    assert!(uploads(&first, &[]).await.is_empty());

    // None are left, and then it says how many there are.
    let next = machine().await;
    next.one_time_key_count_left_out().await.unwrap();
    assert_eq!(uploads(&next, &[None, Some(50)]).await, [0, 50]);

    // Two questions are under way: the answer to the second loses none of the
    // keys that were made on the first.
    let next = machine().await;
    next.one_time_key_count_left_out().await.unwrap();
    let mut answer = keys_upload_response();
    answer.one_time_key_counts.clear();
    let one = next.outgoing_requests().await.unwrap();
    let two = next.outgoing_requests().await.unwrap();
    for requests in [one, two] {
        let question = requests.iter().find(|request| is_upload(request)).expect("a question");
        next.mark_request_as_sent(question.request_id(), &answer).await.unwrap();
    }
    assert_eq!(uploads(&next, &[Some(50)]).await, [50]);

    // Nothing is answered: three questions, and no more.
    let next = machine().await;
    next.one_time_key_count_left_out().await.unwrap();
    for asked in [true, true, true, false, false] {
        assert_eq!(next.outgoing_requests().await.unwrap().iter().any(is_upload), asked);
    }

    // It stops to tell any count: keys are made once, also after more starts.
    let next = machine().await;
    next.one_time_key_count_left_out().await.unwrap();
    assert_eq!(uploads(&next, &[None, None]).await, [0, 50]);
    let next = machine().await;
    next.one_time_key_count_left_out().await.unwrap();
    assert!(uploads(&next, &[]).await.is_empty());
}

#[async_test]
async fn test_keys_for_upload() {
    let machine = OlmMachine::new(user_id(), alice_device_id()).await;

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let key_counts = BTreeMap::from([(OneTimeKeyAlgorithm::SignedCurve25519, 49u8.into())]);

    machine
        .receive_sync_changes(
            EncryptionSyncChanges {
                to_device_events: Vec::new(),
                changed_devices: &Default::default(),
                one_time_keys_counts: &key_counts,
                unused_fallback_keys: None,
                next_batch_token: None,
            },
            &decryption_settings,
        )
        .await
        .expect("We should be able to update our one-time key counts");

    let (ed25519_key, mut request) = {
        let cache = machine.store().cache().await.unwrap();
        let account = cache.account().await.unwrap();
        let ed25519_key = account.identity_keys().ed25519;

        let request =
            machine.keys_for_upload(&account).await.expect("Can't prepare initial key upload");
        (ed25519_key, request)
    };

    let one_time_key: SignedKey = request
        .one_time_keys
        .values_mut()
        .next()
        .expect("One time keys should be generated")
        .deserialize_as_unchecked()
        .unwrap();

    let ret = ed25519_key.verify_json(
        machine.user_id(),
        &DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, machine.device_id()),
        &one_time_key,
    );
    ret.unwrap();

    let device_keys: DeviceKeys = request.device_keys.unwrap().deserialize_as().unwrap();

    let ret = ed25519_key.verify_json(
        machine.user_id(),
        &DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, machine.device_id()),
        &device_keys,
    );
    ret.unwrap();

    let response = {
        let cache = machine.store().cache().await.unwrap();
        let account = cache.account().await.unwrap();

        let mut response = keys_upload_response();
        response.one_time_key_counts.insert(
            OneTimeKeyAlgorithm::SignedCurve25519,
            account.max_one_time_keys().try_into().unwrap(),
        );

        response
    };

    machine.receive_keys_upload_response(&response).await.unwrap();

    {
        let cache = machine.store().cache().await.unwrap();
        let account = cache.account().await.unwrap();
        let ret = machine.keys_for_upload(&account).await;
        assert!(ret.is_none());
    }
}

#[async_test]
async fn test_keys_query() {
    let (machine, _) = get_prepared_machine_test_helper(user_id(), false).await;
    let response = keys_query_response();
    let alice_id = user_id!("@alice:example.org");
    let alice_device_id: &DeviceId = device_id!("JLAFKJWSCS");

    let alice_devices = machine.store().get_user_devices(alice_id).await.unwrap();
    assert!(alice_devices.devices().peekable().peek().is_none());

    let req_id = TransactionId::new();
    machine.receive_keys_query_response(&req_id, &response).await.unwrap();

    let device = machine.store().get_device(alice_id, alice_device_id).await.unwrap().unwrap();
    assert_eq!(device.user_id(), alice_id);
    assert_eq!(device.device_id(), alice_device_id);
}

#[async_test]
async fn test_late_keys_query_response_updates_own_device() {
    // Inspired by a bug report[1], even though it looks like the client behaved
    // OK in that situation: the user was told their brand-new device was
    // unverified, and it looks like the root cause was that the server dropped
    // their identity information after the client has uploaded it successfully.
    //
    // Either way, it seemed good to have a test that confirms that even if
    // we've created a device and checked whether it's verified before we
    // receive the identity information from /keys/query, we change our minds
    // and consider it verified after we have received that information.
    //
    // [1]: https://github.com/element-hq/element-web-rageshakes/issues/33537

    use test_json::keys_query_sets::VerificationViolationTestData as DataSet;

    // Given we just created a new device and all its keys
    let device_id = device_id!("MYDEVICE");
    let machine = OlmMachine::new(DataSet::own_id(), device_id).await;
    machine.bootstrap_cross_signing(false).await.unwrap();

    // And it's not verified yet because we have not yet received identity
    // information via /keys/query
    let device =
        machine.get_device(DataSet::own_id(), machine.device_id(), None).await.unwrap().unwrap();

    assert!(!device.is_cross_signing_trusted());

    // When we receive that identity information
    let keys_query = build_keys_query_for_device(&device, &machine).await;
    machine.receive_keys_query_response(&TransactionId::new(), &keys_query).await.unwrap();

    // Then the device is verified
    let device =
        machine.get_device(DataSet::own_id(), machine.device_id(), None).await.unwrap().unwrap();

    assert!(device.is_cross_signing_trusted());
}

/// Given an OlmMachine and Device, build a /keys/query response that contains
/// identity information and a device signature, so this device will be verified
/// after we process this.
async fn build_keys_query_for_device(device: &Device, machine: &OlmMachine) -> KeysQueryResponse {
    let account_private_key = steal_account_private_key(machine).await;
    let device_public_key = device.device_keys.curve25519_key().unwrap();
    let machine_private_keys = extract_private_keys(machine).await;

    let builder = KeyQueryResponseTemplate::new(machine.user_id().to_owned())
        .with_cross_signing_keys(
            machine_private_keys.master_key,
            machine_private_keys.self_signing_key,
            machine_private_keys.user_signing_key,
        )
        .with_device(
            device.device_id(),
            &device_public_key,
            &account_private_key,
            KeyQueryResponseTemplateDeviceOptions::new().verified(true),
        );

    builder.build_response()
}

/// Hack to extract the private key information from an OlmMachine. We do this
/// via "pickling" the underlying account and then deserializing the pickled
/// info.
///
/// Note: this does not represent a security hole: owning an OlmMachine means
/// you are in control of its secrets, we just made it hard to extract the
/// actual private key because it's usually not what you want, so we are trying
/// to persuade you not to do it. In our case, for testing, we want to simulate
/// a valid /keys/query response so we need to make use of it.
///
/// This function will fail if the serialization format of vodozemac's
/// `AccountPickle` struct changes.
async fn steal_account_private_key(machine: &OlmMachine) -> Box<Ed25519SecretKey> {
    /// Fake version of `vodozemac::types::ed25519::SecretKeys`
    #[derive(Deserialize)]
    enum SecretKeysHack {
        Normal(Box<Ed25519SecretKey>),
    }

    /// Fake version of `vodozemac::olm::account::AccountPickle`
    #[derive(Deserialize)]
    struct AccountPickleHack {
        /// In the real `AccountPickle`, `signing_key` is an
        /// Ed25519KeypairPickle, which is an alias for `SecretKeys`.
        signing_key: SecretKeysHack,
    }

    // Serialize the underlying AccountPickle which contains the account's
    // private key
    let account_pickle =
        machine.inner.store.transaction().await.account().await.unwrap().pickle().pickle;

    let serialized_account_pickle = serde_json::to_vec(&account_pickle).unwrap();

    // Deserialize it as our fake struct, so we can access its info.
    let account_pickle_hack: AccountPickleHack =
        serde_json::from_slice(&serialized_account_pickle).unwrap();

    let SecretKeysHack::Normal(signing_key) = account_pickle_hack.signing_key;

    signing_key
}

/// The private keys of an OlmMachine
struct ExtractedPrivateKeys {
    master_key: Ed25519SecretKey,
    self_signing_key: Ed25519SecretKey,
    user_signing_key: Ed25519SecretKey,
}

/// Get the private keys out of an OlmMachine so we can use them to craft a
/// /keys/query response containing our identity info.
async fn extract_private_keys(machine: &OlmMachine) -> ExtractedPrivateKeys {
    let pi = machine.inner.store.private_identity();
    let lock = pi.lock().await;

    let master_key = Ed25519SecretKey::from_base64(
        &lock.master_key.lock().await.as_ref().unwrap().export_seed(),
    )
    .unwrap();

    let self_signing_key = Ed25519SecretKey::from_base64(
        &lock.self_signing_key.lock().await.as_ref().unwrap().export_seed(),
    )
    .unwrap();

    let user_signing_key = Ed25519SecretKey::from_base64(
        &lock.user_signing_key.lock().await.as_ref().unwrap().export_seed(),
    )
    .unwrap();

    ExtractedPrivateKeys { master_key, self_signing_key, user_signing_key }
}

#[async_test]
async fn test_query_keys_for_users() {
    let (machine, _) = get_prepared_machine_test_helper(user_id(), false).await;
    let alice_id = user_id!("@alice:example.org");
    let (_, request) = machine.query_keys_for_users(vec![alice_id]);
    assert!(request.device_keys.contains_key(alice_id));
}

#[async_test]
async fn test_missing_sessions_calculation() {
    let (machine, _) = get_machine_after_query_test_helper().await;

    let alice = alice_id();
    let alice_device = alice_device_id();

    let (_, missing_sessions) =
        machine.get_missing_sessions(iter::once(alice)).await.unwrap().unwrap();

    assert!(missing_sessions.one_time_keys.contains_key(alice));
    let user_sessions = missing_sessions.one_time_keys.get(alice).unwrap();
    assert!(user_sessions.contains_key(alice_device));
}

#[async_test]
async fn test_room_key_sharing() {
    let (alice, bob) = get_machine_pair_with_session(alice_id(), user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    let (decrypted, room_key_updates) =
        send_room_key_to_device(&alice, &bob, room_id).await.unwrap();

    let event = decrypted[0].to_raw().deserialize().unwrap();

    if let AnyToDeviceEvent::RoomKey(event) = event {
        assert_eq!(&event.sender, alice.user_id());
        assert!(event.content.session_key.is_empty());
    } else {
        panic!("expected RoomKeyEvent found {event:?}");
    }

    let alice_session =
        alice.inner.group_session_manager.get_outbound_group_session(room_id).unwrap();

    let session = bob.store().get_inbound_group_session(room_id, alice_session.session_id()).await;

    assert!(session.unwrap().is_some());

    assert_eq!(room_key_updates.len(), 1);
    assert_eq!(room_key_updates[0].room_id, room_id);
    assert_eq!(room_key_updates[0].session_id, alice_session.session_id());
}

#[async_test]
async fn test_session_encryption_info_can_be_fetched() {
    // Given a megolm session has been established
    let (alice, bob) = get_machine_pair_with_session(alice_id(), user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    send_room_key_to_device(&alice, &bob, room_id).await.unwrap();

    let alice_session =
        alice.inner.group_session_manager.get_outbound_group_session(room_id).unwrap();

    let session = bob
        .store()
        .get_inbound_group_session(room_id, alice_session.session_id())
        .await
        .unwrap()
        .unwrap();

    // When I request the encryption info about this session
    let encryption_info =
        bob.get_session_encryption_info(room_id, session.session_id(), alice_id()).await.unwrap();

    // Then the expected info is returned
    assert_eq!(encryption_info.sender, alice_id());
    assert_eq!(encryption_info.sender_device.as_deref(), Some(alice_device_id()));
    assert_let!(
        AlgorithmInfo::MegolmV1AesSha2 { curve25519_key, .. } = &encryption_info.algorithm_info
    );
    assert_eq!(*curve25519_key, alice_session.sender_key().to_string());
    assert_eq!(
        encryption_info.verification_state,
        VerificationState::Unverified(VerificationLevel::UnsignedDevice)
    );
}

#[async_test]
async fn test_to_device_messages_from_dehydrated_devices_are_ignored() {
    // Given alice's device is dehydrated
    let (alice, bob) = create_dehydrated_machine_and_pair().await;

    // When we send a to-device message from alice to bob (Note: we send a
    // room_key message, but it could be any to-device message.)
    let room_id = room_id!("!test:example.org");
    let (decrypted, room_key_updates) =
        send_room_key_to_device(&alice, &bob, room_id).await.unwrap();

    // Then the to-device message was discarded, because it was from a
    // dehydrated device
    assert!(decrypted.is_empty());

    // And the room key was not imported as a session
    let alice_session =
        alice.inner.group_session_manager.get_outbound_group_session(room_id).unwrap();
    let session = bob.store().get_inbound_group_session(room_id, alice_session.session_id()).await;
    assert!(session.unwrap().is_none());

    assert!(room_key_updates.is_empty());
}

/// "Send" a to-device message containing a room key from sender to receiver.
///
/// (Actually constructs the JSON of a to-device message from `sender` and feeds
/// it in to `receiver`'s `receive_sync_changes` method.
///
/// Returns the return value of `receive_sync_changes`, which is a tuple of
/// (decrypted to-device events, updated room keys).
async fn send_room_key_to_device(
    sender: &OlmMachine,
    receiver: &OlmMachine,
    room_id: &RoomId,
) -> OlmResult<(Vec<ProcessedToDeviceEvent>, Vec<RoomKeyInfo>)> {
    let to_device_requests = sender
        .share_room_key(room_id, iter::once(receiver.user_id()), EncryptionSettings::default())
        .await
        .unwrap();

    let event = ToDeviceEvent::new(
        sender.user_id().to_owned(),
        to_device_requests_to_content(to_device_requests),
    );
    let event = json_convert(&event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    receiver
        .receive_sync_changes(
            EncryptionSyncChanges {
                to_device_events: vec![event],
                changed_devices: &Default::default(),
                one_time_keys_counts: &Default::default(),
                unused_fallback_keys: None,
                next_batch_token: None,
            },
            &decryption_settings,
        )
        .await
}

/// Create an alice, bob pair where alice's device is dehydrated. Create a
/// session for messages from alice to bob, and ensure bob knows alice's device
/// is dehydrated.
async fn create_dehydrated_machine_and_pair() -> (OlmMachine, OlmMachine) {
    // Create a store holding info about an account that is linked to a
    // dehydrated device. This should never happen in real life, so we have to
    // poke the info into the store directly.
    let alice_store = MemoryStore::new();
    let alice_dehydrated_account = Account::new_dehydrated(alice_id());
    let mut alice_static_account = alice_dehydrated_account.static_data().clone();
    alice_static_account.dehydrated = true;
    let alice_device = DeviceData::from_account(&alice_dehydrated_account);
    let alice_dehydrated_device_id = alice_device.device_id().to_owned();
    alice_device.set_trust_state(LocalTrust::Verified);

    let changes = Changes {
        devices: DeviceChanges { new: vec![alice_device], ..Default::default() },
        ..Default::default()
    };
    alice_store.save_changes(changes).await.expect("Failed to same changes to the store");
    alice_store
        .save_pending_changes(PendingChanges { account: Some(alice_dehydrated_account) })
        .await
        .expect("Failed to save pending changes to the store");

    // Create the alice machine using the store we have made (and also create a
    // normal bob machine)
    get_machine_pair_with_session_using_store(
        alice_id(),
        user_id(),
        false,
        alice_store,
        &alice_dehydrated_device_id,
    )
    .await
}

#[async_test]
async fn test_request_missing_secrets() {
    let (alice, _) = get_machine_pair_with_session(alice_id(), bob_id(), false).await;

    let should_query_secrets = alice.query_missing_secrets_from_other_sessions().await.unwrap();

    assert!(should_query_secrets);

    let outgoing_to_device = alice
        .outgoing_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|outgoing| match outgoing.request.as_ref() {
            AnyOutgoingRequest::ToDeviceRequest(request) => {
                request.event_type.to_string() == "m.secret.request"
            }
            _ => false,
        })
        .collect_vec();

    assert_eq!(outgoing_to_device.len(), 4);

    // The second time, as there are already in-flight requests, it should have
    // no effect.
    let should_query_secrets_now = alice.query_missing_secrets_from_other_sessions().await.unwrap();
    assert!(!should_query_secrets_now);
}

#[async_test]
async fn test_request_missing_secrets_cross_signed() {
    let (alice, bob) = get_machine_pair_with_session(alice_id(), bob_id(), false).await;

    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;

    let should_query_secrets = alice.query_missing_secrets_from_other_sessions().await.unwrap();

    assert!(should_query_secrets);

    let outgoing_to_device = alice
        .outgoing_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|outgoing| match outgoing.request.as_ref() {
            AnyOutgoingRequest::ToDeviceRequest(request) => {
                request.event_type.to_string() == "m.secret.request"
            }
            _ => false,
        })
        .collect_vec();
    assert_eq!(outgoing_to_device.len(), 1);

    // The second time, as there are already in-flight requests, it should have
    // no effect.
    let should_query_secrets_now = alice.query_missing_secrets_from_other_sessions().await.unwrap();
    assert!(!should_query_secrets_now);
}

#[async_test]
async fn test_megolm_encryption() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), EncryptionSettings::default())
        .await
        .unwrap();

    let event = ToDeviceEvent::new(
        alice.user_id().to_owned(),
        to_device_requests_to_content(to_device_requests),
    );

    let mut room_keys_received_stream = Box::pin(bob.store().room_keys_received_stream());

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let group_session = bob
        .store()
        .with_transaction(async |tr| {
            let res = bob
                .decrypt_to_device_event(tr, &event, &mut Changes::default(), &decryption_settings)
                .await?;
            Ok(res)
        })
        .await
        .unwrap()
        .inbound_group_session
        .unwrap();
    let sessions = std::slice::from_ref(&group_session);
    bob.store().save_inbound_group_sessions(sessions).await.unwrap();

    // when we decrypt the room key, the
    // inbound_group_session_streamroom_keys_received_stream should tell us
    // about it.
    let room_keys = room_keys_received_stream
        .next()
        .now_or_never()
        .flatten()
        .expect("We should have received an update of room key infos")
        .unwrap();
    assert_eq!(room_keys.len(), 1);
    assert_eq!(room_keys[0].session_id, group_session.session_id());

    let plaintext = "It is a secret to everybody";

    let content = RoomMessageEventContent::text_plain(plaintext);

    let result = alice
        .encrypt_room_event(room_id, AnyMessageLikeEventContent::RoomMessage(content.clone()))
        .await
        .unwrap();

    let event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "content": result.content,
    });

    let event = json_convert(&event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let decryption_result =
        bob.try_decrypt_room_event(&event, room_id, &decryption_settings).await.unwrap();
    assert_let!(RoomEventDecryptionResult::Decrypted(decrypted_event) = decryption_result);
    let decrypted_event = decrypted_event.event.deserialize().unwrap();

    if let AnyTimelineEvent::MessageLike(AnyMessageLikeEvent::RoomMessage(
        MessageLikeEvent::Original(OriginalMessageLikeEvent { sender, content, .. }),
    )) = decrypted_event
    {
        assert_eq!(&sender, alice.user_id());
        if let MessageType::Text(c) = &content.msgtype {
            assert_eq!(&c.body, plaintext);
        } else {
            panic!("Decrypted event has a mismatched content");
        }
    } else {
        panic!("Decrypted room event has the wrong type");
    }

    // Just decrypting the event should _not_ cause an update on the
    // inbound_group_session_stream.
    if let Some(igs) = room_keys_received_stream.next().now_or_never() {
        panic!("Session stream unexpectedly returned update: {igs:?}");
    }
}

/// Helper function to set up end-to-end Megolm encryption between two devices.
///
/// Creates two devices, Alice and Bob, and has Alice create an outgoing Megolm
/// session in the given room, whose decryption key is shared with Bob via a
/// to-device message.
///
/// # Arguments
///
/// - `room_id` - The RoomId for which to set up Megolm encryption.
///
/// # Returns
///
/// A tuple containing the alice and bob OlmMachine instances.
#[cfg(feature = "experimental-encrypted-state-events")]
async fn megolm_encryption_setup_helper(room_id: &RoomId) -> (OlmMachine, OlmMachine) {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;

    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), EncryptionSettings::default())
        .await
        .unwrap();

    let event = ToDeviceEvent::new(
        alice.user_id().to_owned(),
        to_device_requests_to_content(to_device_requests),
    );

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let group_session = bob
        .store()
        .with_transaction(async |tr| {
            let res = bob
                .decrypt_to_device_event(tr, &event, &mut Changes::default(), &decryption_settings)
                .await?;
            Ok(res)
        })
        .await
        .unwrap()
        .inbound_group_session
        .unwrap();
    let sessions = std::slice::from_ref(&group_session);
    bob.store().save_inbound_group_sessions(sessions).await.unwrap();

    (alice, bob)
}

/// Verifies that Megolm-encrypted state events can be encrypted and decrypted
/// correctly, and that the decrypted event matches the expected type and
/// content.
#[cfg(feature = "experimental-encrypted-state-events")]
#[async_test]
async fn test_megolm_state_encryption() {
    use ruma::events::{AnyStateEvent, EmptyStateKey};

    let room_id = room_id!("!test:example.org");
    let (alice, bob) = megolm_encryption_setup_helper(room_id).await;

    let plaintext = "It is a secret to everybody";
    let content = RoomTopicEventContent::new(plaintext.to_owned());
    let encrypted_content =
        alice.encrypt_state_event(room_id, content, EmptyStateKey).await.unwrap();

    let event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "state_key": "m.room.topic:",
        "content": encrypted_content,
    });

    let event = json_convert(&event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let decryption_result =
        bob.try_decrypt_room_event(&event, room_id, &decryption_settings).await.unwrap();

    assert_let!(RoomEventDecryptionResult::Decrypted(decrypted_event) = decryption_result);

    let decrypted_event = decrypted_event.event.deserialize().unwrap();

    if let AnyTimelineEvent::State(AnyStateEvent::RoomTopic(StateEvent::Original(
        OriginalRoomTopicEvent { sender, content, .. },
    ))) = decrypted_event
    {
        assert_eq!(&sender, alice.user_id());
        assert_eq!(&content.topic, plaintext);
    } else {
        panic!("Decrypted room event has the wrong type");
    }
}

/// Verifies that decryption fails with StateKeyVerificationFailed when
/// unpacking the state_key of the decrypted event yields an event type that
/// does not exist or does not match the type in the decrypted ciphertext.
#[cfg(feature = "experimental-encrypted-state-events")]
#[async_test]
async fn test_megolm_state_encryption_bad_type() {
    use ruma::events::EmptyStateKey;

    let room_id = room_id!("!test:example.org");
    let (alice, bob) = megolm_encryption_setup_helper(room_id).await;

    let plaintext = "It is a secret to everybody";
    let content = RoomTopicEventContent::new(plaintext.to_owned());
    let encrypted_content =
        alice.encrypt_state_event(room_id, content, EmptyStateKey).await.unwrap();

    let bad_type_event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "state_key": "m.room.malformed:",
        "content": encrypted_content,
    });

    let bad_type_event = json_convert(&bad_type_event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let bad_type_decryption_result =
        bob.try_decrypt_room_event(&bad_type_event, room_id, &decryption_settings).await.unwrap();

    assert_matches!(
        bad_type_decryption_result,
        RoomEventDecryptionResult::UnableToDecrypt(UnableToDecryptInfo {
            reason: UnableToDecryptReason::StateKeyVerificationFailed,
            ..
        })
    );
}

/// Verifies that decryption fails with StateKeyVerificationFailed when
/// unpacking the state_key of the decrypted event yields a state_key that does
/// not match the state_key in the decrypted ciphertext.
#[cfg(feature = "experimental-encrypted-state-events")]
#[async_test]
async fn test_megolm_state_encryption_bad_state_key() {
    use ruma::events::EmptyStateKey;

    let room_id = room_id!("!test:example.org");
    let (alice, bob) = megolm_encryption_setup_helper(room_id).await;

    let plaintext = "It is a secret to everybody";
    let content = RoomTopicEventContent::new(plaintext.to_owned());
    let encrypted_content =
        alice.encrypt_state_event(room_id, content, EmptyStateKey).await.unwrap();

    let bad_state_key_event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "state_key": "m.room.malformed:",
        "content": encrypted_content,
    });

    let bad_state_key_event = json_convert(&bad_state_key_event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let bad_state_key_decryption_result = bob
        .try_decrypt_room_event(&bad_state_key_event, room_id, &decryption_settings)
        .await
        .unwrap();

    assert_matches!(
        bad_state_key_decryption_result,
        RoomEventDecryptionResult::UnableToDecrypt(UnableToDecryptInfo {
            reason: UnableToDecryptReason::StateKeyVerificationFailed,
            ..
        })
    );
}

#[cfg(feature = "experimental-encrypted-state-events")]
#[async_test]
async fn test_megolm_state_encryption_outer_state_key_no_inner() {
    let room_id = room_id!("!test:example.org");
    let (alice, bob) = megolm_encryption_setup_helper(room_id).await;

    // Construct an inner message-like event and encrypt it.
    let plaintext = "It is a secret to everybody";
    let content = RoomMessageEventContent::text_plain(plaintext);
    let encrypted_content = alice
        .encrypt_room_event(room_id, AnyMessageLikeEventContent::RoomMessage(content))
        .await
        .unwrap()
        .content;

    // Construct an outer event that has `state_key` defined.
    let event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "state_key": "m.room.message:",
        "content": encrypted_content,
    });

    let event = json_convert(&event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let decryption_result =
        bob.try_decrypt_room_event(&event, room_id, &decryption_settings).await.unwrap();

    assert_matches!(
        decryption_result,
        RoomEventDecryptionResult::UnableToDecrypt(UnableToDecryptInfo {
            reason: UnableToDecryptReason::StateKeyVerificationFailed,
            ..
        })
    );
}

#[cfg(feature = "experimental-encrypted-state-events")]
#[async_test]
async fn test_megolm_state_encryption_inner_state_key_no_outer() {
    use ruma::events::EmptyStateKey;

    let room_id = room_id!("!test:example.org");
    let (alice, bob) = megolm_encryption_setup_helper(room_id).await;

    // Construct an inner state event (with state key) and encrypt it.
    let plaintext = "It is a secret to everybody";
    let content = RoomTopicEventContent::new(plaintext.to_owned());
    let encrypted_content =
        alice.encrypt_state_event(room_id, content, EmptyStateKey).await.unwrap();

    // Construct an outer event without a state key.
    let event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "content": encrypted_content,
    });

    let event = json_convert(&event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let decryption_result =
        bob.try_decrypt_room_event(&event, room_id, &decryption_settings).await.unwrap();

    assert_matches!(
        decryption_result,
        RoomEventDecryptionResult::UnableToDecrypt(UnableToDecryptInfo {
            reason: UnableToDecryptReason::StateKeyVerificationFailed,
            ..
        })
    );
}

#[async_test]
async fn test_withheld_unverified() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    let room_keys_withheld_received_stream = bob.store().room_keys_withheld_received_stream();
    let mut room_keys_withheld_received_stream = pin!(room_keys_withheld_received_stream);

    let encryption_settings = EncryptionSettings::default();
    let encryption_settings = EncryptionSettings {
        sharing_strategy: CollectStrategy::OnlyTrustedDevices,
        ..encryption_settings
    };

    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), encryption_settings)
        .await
        .expect("Share room key should be ok");

    // Here there will be only one request, and it's for a m.room_key.withheld

    // Transform that into an event to feed it back to bob machine
    let wh_content = to_device_requests[0]
        .messages
        .values()
        .next()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .deserialize_as_unchecked::<RoomKeyWithheldContent>()
        .expect("Deserialize should work");

    let event = ToDeviceEvent::new(alice.user_id().to_owned(), wh_content);

    let event = json_convert(&event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    bob.receive_sync_changes(
        EncryptionSyncChanges {
            to_device_events: vec![event],
            changed_devices: &Default::default(),
            one_time_keys_counts: &Default::default(),
            unused_fallback_keys: None,
            next_batch_token: None,
        },
        &decryption_settings,
    )
    .await
    .unwrap();

    // We should receive a notification on the
    // room_keys_withheld_received_stream
    let withheld_received = room_keys_withheld_received_stream
        .next()
        .now_or_never()
        .flatten()
        .expect("We should have received a notification of room key being withheld");
    assert_eq!(withheld_received.len(), 1);

    assert_eq!(&withheld_received[0].room_id, room_id);
    assert_let!(
        RoomKeyWithheldContent::MegolmV1AesSha2(MegolmV1AesSha2WithheldContent::Unverified(
            unverified_withheld_content
        )) = &withheld_received[0].withheld_event.content
    );
    assert_eq!(unverified_withheld_content.room_id, room_id);

    let plaintext = "You shouldn't be able to decrypt that message";

    let content = RoomMessageEventContent::text_plain(plaintext);

    let result = alice
        .encrypt_room_event(room_id, AnyMessageLikeEventContent::RoomMessage(content.clone()))
        .await
        .unwrap();

    let room_event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "content": result.content,
    });
    let room_event = json_convert(&room_event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
    let decrypt_result = bob.decrypt_room_event(&room_event, room_id, &decryption_settings).await;

    assert_matches!(&decrypt_result, Err(MegolmError::MissingRoomKey(Some(_))));

    let err = decrypt_result.err().unwrap();
    assert_matches!(err, MegolmError::MissingRoomKey(Some(WithheldCode::Unverified)));

    // Also check `try_decrypt_room_event`.
    let decrypt_result =
        bob.try_decrypt_room_event(&room_event, room_id, &decryption_settings).await.unwrap();
    assert_let!(RoomEventDecryptionResult::UnableToDecrypt(utd_info) = decrypt_result);
    assert!(utd_info.session_id.is_some());
    assert_eq!(
        utd_info.reason,
        UnableToDecryptReason::MissingMegolmSession {
            withheld_code: Some(WithheldCode::Unverified)
        }
    );
}

/// Test what happens when we feed an unencrypted event into the decryption
/// functions
#[async_test]
async fn test_decrypt_unencrypted_event() {
    let (bob, _) = get_prepared_machine_test_helper(user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    let event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": user_id(),
        // it's actually the lack of an `algorithm` that upsets it, rather than the event type.
        "type": "m.room.encrypted",
        "content":  RoomMessageEventContent::text_plain("plain"),
    });

    let event = json_convert(&event).unwrap();

    // decrypt_room_event should return an error
    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
    assert_matches!(
        bob.decrypt_room_event(&event, room_id, &decryption_settings).await,
        Err(MegolmError::JsonError(..))
    );

    // so should get_room_event_encryption_info
    assert_matches!(
        bob.get_room_event_encryption_info(&event, room_id).await,
        Err(MegolmError::JsonError(..))
    );
}

/// This only bootstrap cross-signing but it will not sign the current device !!
pub async fn setup_cross_signing_for_machine_test_helper(alice: &OlmMachine, bob: &OlmMachine) {
    let CrossSigningBootstrapRequests { upload_signing_keys_req: alice_upload_signing, .. } =
        alice.bootstrap_cross_signing(false).await.expect("Expect Alice x-signing key request");

    let CrossSigningBootstrapRequests { upload_signing_keys_req: bob_upload_signing, .. } =
        bob.bootstrap_cross_signing(false).await.expect("Expect Bob x-signing key request");

    let bob_device_keys = bob
        .get_device(bob.user_id(), bob.device_id(), None)
        .await
        .unwrap()
        .unwrap()
        .as_device_keys()
        .to_owned();

    let alice_device_keys = alice
        .get_device(alice.user_id(), alice.device_id(), None)
        .await
        .unwrap()
        .unwrap()
        .as_device_keys()
        .to_owned();

    // We only want to setup cross signing we don't actually sign the current
    // devices. so we ignore the new device signatures
    let json = json!({
        "device_keys": {
            bob.user_id() : { bob.device_id() : bob_device_keys},
            alice.user_id() : { alice.device_id():  alice_device_keys }
        },
        "failures": {},
        "master_keys": {
            bob.user_id() : bob_upload_signing.master_key.unwrap(),
            alice.user_id() : alice_upload_signing.master_key.unwrap()
        },
        "user_signing_keys": {
            bob.user_id() : bob_upload_signing.user_signing_key.unwrap(),
            alice.user_id() : alice_upload_signing.user_signing_key.unwrap()
        },
        "self_signing_keys": {
            bob.user_id() : bob_upload_signing.self_signing_key.unwrap(),
            alice.user_id() : alice_upload_signing.self_signing_key.unwrap()
        },
      }
    );

    let kq_response = ruma_response_from_json(&json);
    alice.receive_keys_query_response(&TransactionId::new(), &kq_response).await.unwrap();
    bob.receive_keys_query_response(&TransactionId::new(), &kq_response).await.unwrap();
}

async fn sign_alice_device_for_machine_test_helper(alice: &OlmMachine, bob: &OlmMachine) {
    let CrossSigningBootstrapRequests {
        upload_signing_keys_req: upload_signing,
        upload_signatures_req: upload_signature,
        ..
    } = alice.bootstrap_cross_signing(false).await.expect("Expect Alice x-signing key request");

    let mut device_keys = alice
        .get_device(alice.user_id(), alice.device_id(), None)
        .await
        .unwrap()
        .unwrap()
        .as_device_keys()
        .to_owned();

    let raw_extracted =
        upload_signature.signed_keys.get(alice.user_id()).unwrap().iter().next().unwrap().1.get();

    let new_signature: DeviceKeys = serde_json::from_str(raw_extracted).unwrap();

    let self_sign_key_id = upload_signing
        .self_signing_key
        .as_ref()
        .unwrap()
        .get_first_key_and_id()
        .unwrap()
        .0
        .to_owned();

    device_keys.signatures.add_signature(
        alice.user_id().to_owned(),
        self_sign_key_id.to_owned(),
        new_signature.signatures.get_signature(alice.user_id(), &self_sign_key_id).unwrap(),
    );

    let updated_keys_with_x_signing = json!({ device_keys.device_id.to_string(): device_keys });

    let json = json!({
        "device_keys": {
            alice.user_id() : updated_keys_with_x_signing
        },
        "failures": {},
        "master_keys": {
            alice.user_id() : upload_signing.master_key.unwrap(),
        },
        "user_signing_keys": {
            alice.user_id() : upload_signing.user_signing_key.unwrap(),
        },
        "self_signing_keys": {
            alice.user_id() : upload_signing.self_signing_key.unwrap(),
        },
      }
    );

    let kq_response = ruma_response_from_json(&json);
    alice.receive_keys_query_response(&TransactionId::new(), &kq_response).await.unwrap();
    bob.receive_keys_query_response(&TransactionId::new(), &kq_response).await.unwrap();
}

#[async_test]
#[cfg(feature = "automatic-room-key-forwarding")]
async fn test_query_ratcheted_key() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    // Need a second bob session to check gossiping
    let bob_id = user_id();
    let bob_other_device = device_id!("OTHERBOB");
    let bob_other_machine = OlmMachine::new(bob_id, bob_other_device).await;
    let bob_other_device = DeviceData::from_machine_test_helper(&bob_other_machine).await.unwrap();
    bob.store().save_device_data(&[bob_other_device]).await.unwrap();
    bob.get_device(bob_id, device_id!("OTHERBOB"), None)
        .await
        .unwrap()
        .expect("should exist")
        .set_trust_state(LocalTrust::Verified);

    alice.create_outbound_group_session_with_defaults_test_helper(room_id).await.unwrap();

    let plaintext = "It is a secret to everybody";

    let content = RoomMessageEventContent::text_plain(plaintext);

    let result = alice
        .encrypt_room_event(room_id, AnyMessageLikeEventContent::RoomMessage(content.clone()))
        .await
        .unwrap();

    let room_event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "content": result.content,
    });

    // should share at index 1
    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), EncryptionSettings::default())
        .await
        .unwrap();

    let event = ToDeviceEvent::new(
        alice.user_id().to_owned(),
        to_device_requests_to_content(to_device_requests),
    );

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let group_session = bob
        .store()
        .with_transaction(async |tr| {
            let res = bob
                .decrypt_to_device_event(tr, &event, &mut Changes::default(), &decryption_settings)
                .await?;
            Ok(res)
        })
        .await
        .unwrap()
        .inbound_group_session;
    bob.store().save_inbound_group_sessions(&[group_session.unwrap()]).await.unwrap();

    let room_event = json_convert(&room_event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
    let decrypt_error =
        bob.decrypt_room_event(&room_event, room_id, &decryption_settings).await.unwrap_err();

    if let MegolmError::Decryption(vodo_error) = decrypt_error {
        if let vodozemac::megolm::DecryptionError::UnknownMessageIndex(_, _) = vodo_error {
            // check that key has been requested
            let outgoing_to_devices =
                bob.inner.key_request_machine.outgoing_to_device_requests().await.unwrap();
            assert_eq!(1, outgoing_to_devices.len());
        } else {
            panic!("Should be UnknownMessageIndex error ")
        }
    } else {
        panic!("Should have been unable to decrypt")
    }
}

#[async_test]
async fn test_room_key_over_megolm() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), EncryptionSettings::default())
        .await
        .unwrap();

    let event = ToDeviceEvent {
        sender: alice.user_id().to_owned(),
        content: to_device_requests_to_content(to_device_requests),
        other: Default::default(),
    };
    let event = json_convert(&event).unwrap();
    let changed_devices = DeviceLists::new();
    let key_counts: BTreeMap<_, _> = Default::default();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let _ = bob
        .receive_sync_changes(
            EncryptionSyncChanges {
                to_device_events: vec![event],
                changed_devices: &changed_devices,
                one_time_keys_counts: &key_counts,
                unused_fallback_keys: None,
                next_batch_token: None,
            },
            &decryption_settings,
        )
        .await
        .unwrap();

    let group_session = GroupSession::new(SessionConfig::version_1());
    let session_key = group_session.session_key();
    let session_id = group_session.session_id();

    let content = message_like_event_content!({
        "algorithm": "m.megolm.v1.aes-sha2",
        "room_id": room_id,
        "session_id": session_id,
        "session_key": session_key.to_base64(),
    });

    let result = alice.encrypt_room_event_raw(room_id, "m.room_key", &content).await.unwrap();
    let event = json!({
        "sender": alice.user_id(),
        "content": result.content,
        "type": "m.room.encrypted",
    });

    let event: EncryptedToDeviceEvent = serde_json::from_value(event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let decrypt_result = bob
        .store()
        .with_transaction(async |tr| {
            let res = bob
                .decrypt_to_device_event(tr, &event, &mut Changes::default(), &decryption_settings)
                .await?;
            Ok(res)
        })
        .await;

    assert_matches!(decrypt_result, Err(OlmError::EventError(EventError::UnsupportedAlgorithm)));

    let event: Raw<AnyToDeviceEvent> = json_convert(&event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    bob.receive_sync_changes(
        EncryptionSyncChanges {
            to_device_events: vec![event],
            changed_devices: &changed_devices,
            one_time_keys_counts: &key_counts,
            unused_fallback_keys: None,
            next_batch_token: None,
        },
        &decryption_settings,
    )
    .await
    .unwrap();

    let session = bob.store().get_inbound_group_session(room_id, &session_id).await;

    assert!(session.unwrap().is_none());
}

#[async_test]
async fn test_room_key_with_fake_identity_keys() {
    let room_id = room_id!("!test:localhost");
    let (alice, _) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    let device = DeviceData::from_machine_test_helper(&alice).await.unwrap();
    alice.store().save_device_data(&[device]).await.unwrap();

    let (outbound, mut inbound) = alice
        .store()
        .static_account()
        .create_group_session_pair(room_id, Default::default(), SenderData::unknown())
        .await
        .unwrap();

    let fake_key = Ed25519PublicKey::from_base64("ee3Ek+J2LkkPmjGPGLhMxiKnhiX//xcqaVL4RP6EypE")
        .unwrap()
        .into();
    let signing_keys = SigningKeys::from([(DeviceKeyAlgorithm::Ed25519, fake_key)]);
    inbound.creator_info.signing_keys = signing_keys.into();

    let content = message_like_event_content!({});
    let result = outbound.encrypt("m.dummy", &content).await;
    alice.store().save_inbound_group_sessions(&[inbound]).await.unwrap();

    let event = json!({
        "sender": alice.user_id(),
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "type": "m.room.encrypted",
        "content": result.content,
    });
    let event = json_convert(&event).unwrap();

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
    assert_matches!(
        alice.decrypt_room_event(&event, room_id, &decryption_settings).await,
        Err(MegolmError::MismatchedIdentityKeys { .. })
    );
}

/// Changed for Dirac: a machine of Alice's that knows her public identity,
/// unverified, and holds none of its private keys.
async fn alice_without_keys(alice: &OlmMachine, device_id: &str) -> OlmMachine {
    let machine = OlmMachine::new(alice.user_id(), device_id.into()).await;
    let identity = alice
        .get_identity(alice.user_id(), None)
        .await
        .unwrap()
        .expect("We should know about our own user identity if we bootstrapped it")
        .own()
        .unwrap();
    let mut changes = Changes::default();
    identity.mark_as_unverified();
    changes.identities.new.push(crate::UserIdentityData::Own(identity.inner));
    machine.store().save_changes(changes).await.unwrap();
    machine
}

async fn own_identity_verified(machine: &OlmMachine) -> bool {
    machine
        .get_identity(machine.user_id(), None)
        .await
        .unwrap()
        .expect("We should know about our own user identity")
        .own()
        .unwrap()
        .is_verified()
}

/// Changed for Dirac: only an import of all three private keys, each
/// matching its public key, verifies the identity. One of none, as from a
/// secret store that holds none, or of subkeys alone, also with subkeys
/// held from before, leaves it as it was: anyone can sign our public
/// subkeys with a master key of their own.
#[async_test]
async fn test_importing_some_cross_signing_keys_does_not_verify_the_public_identity() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;
    let all = alice.export_cross_signing_keys().await.unwrap().expect("Alice's keys");
    let second_alice = alice_without_keys(&alice, "ADDITIONAL_MACHINE").await;

    let none = || CrossSigningKeyExport {
        master_key: None,
        self_signing_key: None,
        user_signing_key: None,
    };
    let status = second_alice.import_cross_signing_keys(none()).await.unwrap();
    assert!(!status.has_master && !status.has_self_signing && !status.has_user_signing);
    assert!(!own_identity_verified(&second_alice).await, "nothing imported");

    let subkeys = CrossSigningKeyExport {
        master_key: None,
        self_signing_key: all.self_signing_key.clone(),
        user_signing_key: all.user_signing_key.clone(),
    };
    let status = second_alice.import_cross_signing_keys(subkeys).await.unwrap();
    assert!(status.has_self_signing && status.has_user_signing && !status.has_master);
    assert!(!own_identity_verified(&second_alice).await, "subkeys alone");

    second_alice.import_cross_signing_keys(none()).await.unwrap();
    assert!(!own_identity_verified(&second_alice).await, "nothing new, subkeys held");

    let without_user_signing = CrossSigningKeyExport {
        master_key: all.master_key.clone(),
        self_signing_key: all.self_signing_key.clone(),
        user_signing_key: None,
    };
    second_alice.import_cross_signing_keys(without_user_signing).await.unwrap();
    assert!(!own_identity_verified(&second_alice).await, "two of three");

    second_alice.import_cross_signing_keys(all).await.unwrap();
    assert!(own_identity_verified(&second_alice).await, "all three, each matching");
}

/// Changed for Dirac: an import waits for a `/keys/query` answer being
/// saved, and decides on the identity that answer left: keys of the identity
/// it replaced are refused, and the replacement is not written back over.
#[async_test]
async fn test_importing_cross_signing_keys_decides_on_the_identity_saved_meanwhile() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;
    let old_keys = alice.export_cross_signing_keys().await.unwrap().expect("Alice's keys");
    let second_alice = Arc::new(alice_without_keys(&alice, "ADDITIONAL_MACHINE").await);

    // Alice's identity as another of her devices replaced it.
    let reset = OlmMachine::new(alice.user_id(), "RESETTING_MACHINE".into()).await;
    reset.bootstrap_cross_signing(false).await.unwrap();
    let replacement = reset
        .get_identity(reset.user_id(), None)
        .await
        .unwrap()
        .expect("The new identity")
        .own()
        .unwrap()
        .inner;
    let replacement = crate::OwnUserIdentityData::new(
        replacement.master_key().clone(),
        replacement.self_signing_key().clone(),
        replacement.user_signing_key().clone(),
    )
    .unwrap();

    // A key query answer is being saved when the import starts.
    let wrapper = second_alice.store().crypto_store();
    let writes = wrapper.lock_identity_writes().await;
    let import = spawn({
        let second_alice = second_alice.clone();
        async move { second_alice.import_cross_signing_keys(old_keys).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut changes = Changes::default();
    changes.identities.changed.push(crate::UserIdentityData::Own(replacement.clone()));
    second_alice.store().save_changes(changes).await.unwrap();
    drop(writes);

    assert_matches!(
        import.await.unwrap(),
        Err(crate::SecretImportError::MismatchedPublicKeys { .. }),
        "keys of the identity replaced meanwhile are refused"
    );
    let now = second_alice
        .get_identity(second_alice.user_id(), None)
        .await
        .unwrap()
        .unwrap()
        .own()
        .unwrap();
    assert_eq!(now.master_key(), replacement.master_key(), "the replacement stays");
    assert!(!now.is_verified());
}

/// Changed for Dirac: a secret another device sent, as it arrives.
fn gossiped(
    machine: &OlmMachine,
    name: ruma::events::secret::request::SecretName,
    secret: &str,
) -> crate::GossippedSecret {
    let request_id = TransactionId::new();
    let keys = crate::types::events::olm_v1::OlmV1Keys { ed25519: machine.identity_keys().ed25519 };
    crate::GossippedSecret {
        secret_name: name.clone(),
        gossip_request: crate::GossipRequest {
            request_recipient: machine.user_id().to_owned(),
            request_id: request_id.clone(),
            info: name.into(),
            sent_out: true,
        },
        event: crate::types::events::olm_v1::DecryptedSecretSendEvent {
            sender: machine.user_id().to_owned(),
            recipient: machine.user_id().to_owned(),
            keys: keys.clone(),
            recipient_keys: keys,
            sender_device_keys: None,
            content: crate::types::events::secret_send::SecretSendContent::new(
                request_id,
                secret.to_owned(),
            ),
        },
    }
}

/// Changed for Dirac: a cross-signing key another device sent waits for a
/// `/keys/query` answer being saved, and is checked against the identity
/// that answer left: one of the identity it replaced is refused.
#[async_test]
async fn test_a_gossiped_key_is_checked_against_the_identity_saved_meanwhile() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;
    let old_keys = alice.export_cross_signing_keys().await.unwrap().expect("Alice's keys");
    let second_alice = Arc::new(alice_without_keys(&alice, "ADDITIONAL_MACHINE").await);
    let reset = OlmMachine::new(alice.user_id(), "RESETTING_MACHINE".into()).await;
    reset.bootstrap_cross_signing(false).await.unwrap();
    let replacement =
        reset.get_identity(reset.user_id(), None).await.unwrap().unwrap().own().unwrap().inner;
    let replacement = crate::OwnUserIdentityData::new(
        replacement.master_key().clone(),
        replacement.self_signing_key().clone(),
        replacement.user_signing_key().clone(),
    )
    .unwrap();

    let secret = gossiped(
        &second_alice,
        ruma::events::secret::request::SecretName::CrossSigningSelfSigningKey,
        old_keys.self_signing_key.as_deref().expect("a self-signing key"),
    );
    let wrapper = second_alice.store().crypto_store();
    let writes = wrapper.lock_identity_writes().await;
    let import = spawn({
        let second_alice = second_alice.clone();
        async move { second_alice.store().import_secret(&secret).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut changes = Changes::default();
    changes.identities.changed.push(crate::UserIdentityData::Own(replacement));
    second_alice.store().save_changes(changes).await.unwrap();
    drop(writes);

    assert_matches!(
        import.await.unwrap(),
        Err(crate::SecretImportError::MismatchedPublicKeys { .. }),
        "a key of the identity replaced meanwhile is refused"
    );
    let status = second_alice.cross_signing_status().await;
    assert!(!status.has_self_signing, "nothing of the old identity is installed");
}

/// Changed for Dirac: a device deleted while a message of its opens a new Olm
/// session is not put back.
#[async_test]
async fn test_a_device_deleted_as_it_opens_a_session_stays_deleted() {
    let (alice, bob) = get_machine_pair_with_session(alice_id(), user_id(), false).await;
    let message = alice
        .get_device(bob.user_id(), bob.device_id(), None)
        .await
        .unwrap()
        .expect("Bob's device")
        .encrypt_event_raw("m.dummy", &json!({}), CollectStrategy::AllDevices)
        .await
        .unwrap();
    let sender = async || bob.get_device(alice.user_id(), alice.device_id(), None).await.unwrap();
    let device = sender().await.expect("Alice's device").inner;

    // The answer to a key query is being saved as the message comes.
    let wrapper = bob.store().crypto_store();
    let writes = wrapper.lock_identity_writes().await;
    let settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
    let mut receiving = std::pin::pin!(receive_encrypted_to_device_test_helper(
        alice.user_id(),
        &bob,
        &settings,
        message
    ));
    tokio::time::timeout(Duration::from_millis(100), &mut receiving)
        .await
        .expect_err("it waits for the other writer");
    let devices = DeviceChanges { deleted: vec![device], ..Default::default() };
    bob.store().save_changes(Changes { devices, ..Default::default() }).await.unwrap();
    drop(writes);
    let received = tokio::time::timeout(Duration::from_secs(5), receiving).await.unwrap();
    assert_matches!(received, ProcessedToDeviceEvent::Decrypted { .. });
    assert!(sender().await.is_none());
}

/// Changed for Dirac: a store from before the fix of the import, whose
/// identity was marked as verified with nothing to prove it, has the mark
/// forgotten once when it is opened; one whose device holds the private
/// master key keeps it, and a verification after that first opening stays.
#[async_test]
async fn test_opening_a_store_withdraws_own_trust_nothing_proves() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;

    // The store as the earlier import left it: verified, no private keys,
    // and not yet checked.
    let store = Arc::new(MemoryStore::new());
    let legacy = alice_without_keys_in(&alice, "LEGACY_MACHINE", store.clone()).await;
    let identity =
        legacy.get_identity(legacy.user_id(), None).await.unwrap().unwrap().own().unwrap();
    identity.mark_as_verified();
    let mut changes = Changes::default();
    changes.identities.changed.push(crate::UserIdentityData::Own(identity.inner.clone()));
    legacy.store().save_changes(changes).await.unwrap();
    store.remove_custom_value(OlmMachine::HAS_CHECKED_OWN_TRUST_PROOF).await.unwrap();
    drop(legacy);

    let reopened = reopen(&alice, "LEGACY_MACHINE", store.clone()).await;
    assert!(!own_identity_verified(&reopened).await, "nothing proves the mark");
    // Still known to have been verified: a later change of the identity is
    // a violation, and keys of rooms are withheld from what rests on it.
    let identity =
        reopened.get_identity(reopened.user_id(), None).await.unwrap().unwrap().own().unwrap();
    assert!(identity.was_previously_verified() && identity.has_verification_violation());

    // Verified again, by a verification after the check: it stays.
    let identity =
        reopened.get_identity(reopened.user_id(), None).await.unwrap().unwrap().own().unwrap();
    identity.mark_as_verified();
    let mut changes = Changes::default();
    changes.identities.changed.push(crate::UserIdentityData::Own(identity.inner.clone()));
    reopened.store().save_changes(changes).await.unwrap();
    drop(reopened);
    let again = reopen(&alice, "LEGACY_MACHINE", store).await;
    assert!(own_identity_verified(&again).await, "checked once only");

    // A device that holds the private master key keeps the mark.
    let store = Arc::new(MemoryStore::new());
    let holder = alice_without_keys_in(&alice, "HOLDING_MACHINE", store.clone()).await;
    let all = alice.export_cross_signing_keys().await.unwrap().unwrap();
    holder.import_cross_signing_keys(all).await.unwrap();
    assert!(own_identity_verified(&holder).await);
    store.remove_custom_value(OlmMachine::HAS_CHECKED_OWN_TRUST_PROOF).await.unwrap();
    drop(holder);
    let holder = reopen(&alice, "HOLDING_MACHINE", store.clone()).await;
    assert!(own_identity_verified(&holder).await, "the private master key proves it");

    // One that holds it only in the archive of identities it made,
    // recovered or was given keeps it too.
    {
        let private = holder.store().private_identity();
        let private = private.lock().await;
        private.clear().await;
        let changes = Changes { private_identity: Some(private.clone()), ..Default::default() };
        holder.store().save_changes(changes).await.unwrap();
    }
    assert!(!holder.cross_signing_status().await.has_master);
    store.remove_custom_value(OlmMachine::HAS_CHECKED_OWN_TRUST_PROOF).await.unwrap();
    drop(holder);
    let holder = reopen(&alice, "HOLDING_MACHINE", store).await;
    assert!(own_identity_verified(&holder).await, "the archived master key proves it");
}

/// Changed for Dirac: [`alice_without_keys`], on the given store.
async fn alice_without_keys_in(
    alice: &OlmMachine,
    device_id: &str,
    store: Arc<MemoryStore>,
) -> OlmMachine {
    let machine = reopen(alice, device_id, store).await;
    let identity = alice
        .get_identity(alice.user_id(), None)
        .await
        .unwrap()
        .expect("Alice's identity")
        .own()
        .unwrap();
    let mut changes = Changes::default();
    identity.mark_as_unverified();
    changes.identities.new.push(crate::UserIdentityData::Own(identity.inner));
    machine.store().save_changes(changes).await.unwrap();
    machine
}

/// Changed for Dirac: one of Alice's machines, opened on `store`.
async fn reopen(alice: &OlmMachine, device_id: &str, store: Arc<MemoryStore>) -> OlmMachine {
    OlmMachineBuilder::new(alice.user_id(), device_id.into())
        .with_crypto_store(store)
        .build()
        .await
        .unwrap()
}

#[async_test]
async fn test_importing_private_cross_signing_keys_verifies_the_public_identity() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;

    let second_alice = alice_without_keys(&alice, "ADDITIONAL_MACHINE").await;

    let export = alice
        .export_cross_signing_keys()
        .await
        .unwrap()
        .expect("We should be able to export our cross-signing keys");

    let identity = second_alice
        .get_identity(second_alice.user_id(), None)
        .await
        .unwrap()
        .expect("We should know about our own user identity")
        .own()
        .unwrap();

    assert!(!identity.is_verified(), "Initially our identity should not be verified");

    second_alice
        .import_cross_signing_keys(export)
        .await
        .expect("We should be able to import our cross-signing keys");

    let identity = second_alice
        .get_identity(second_alice.user_id(), None)
        .await
        .unwrap()
        .expect("We should know about our own user identity")
        .own()
        .unwrap();

    assert!(
        identity.is_verified(),
        "Our identity should be verified after we imported the private cross-signing keys"
    );

    let second_bob = alice_without_keys(&bob, "ADDITIONAL_MACHINE").await;

    let export = second_alice
        .export_cross_signing_keys()
        .await
        .unwrap()
        .expect("The machine should now be able to export cross-signing keys as well");

    second_bob.import_cross_signing_keys(export).await.expect_err(
        "Importing cross-signing keys that don't match our public identity should fail",
    );

    let identity = second_bob
        .get_identity(second_bob.user_id(), None)
        .await
        .unwrap()
        .expect("We should know about our own user identity")
        .own()
        .unwrap();

    assert!(
        !identity.is_verified(),
        "Our identity should not be verified when there's a mismatch in the cross-signing keys"
    );
}

#[async_test]
async fn test_importing_private_cross_signing_subkeys_does_not_verify_the_public_identity() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;

    let second_alice = alice_without_keys(&alice, "ADDITIONAL_MACHINE").await;

    let mut export = alice
        .export_cross_signing_keys()
        .await
        .unwrap()
        .expect("We should be able to export our cross-signing keys");
    export.master_key = None;

    let status = second_alice
        .import_cross_signing_keys(export)
        .await
        .expect("We should be able to import our self-signing and user-signing keys");

    assert!(!status.has_master);
    assert!(status.has_self_signing);
    assert!(status.has_user_signing);

    let identity = second_alice
        .get_identity(second_alice.user_id(), None)
        .await
        .unwrap()
        .expect("We should know about our own user identity")
        .own()
        .unwrap();

    assert!(
        !identity.is_verified(),
        "Our identity should not be verified if we didn't import the private master key"
    );
}

#[async_test]
async fn test_importing_no_private_cross_signing_keys_does_not_verify_the_public_identity() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;

    let second_alice = alice_without_keys(&alice, "ADDITIONAL_MACHINE").await;

    let status = second_alice
        .import_cross_signing_keys(CrossSigningKeyExport {
            master_key: None,
            self_signing_key: None,
            user_signing_key: None,
        })
        .await
        .expect("Importing an empty set of cross-signing keys should not fail");

    assert!(!status.has_master);
    assert!(!status.has_self_signing);
    assert!(!status.has_user_signing);

    let identity = second_alice
        .get_identity(second_alice.user_id(), None)
        .await
        .unwrap()
        .expect("We should know about our own user identity")
        .own()
        .unwrap();

    assert!(
        !identity.is_verified(),
        "Our identity should not be verified if we didn't import any private cross-signing keys"
    );
}

#[async_test]
async fn test_wait_on_key_query_doesnt_block_store() {
    // Waiting for a key query shouldn't delay other write attempts to the
    // store. This test will end immediately if it works, and times out after a
    // few seconds if it failed.

    let machine = OlmMachine::new(bob_id(), bob_device_id()).await;

    // Mark Alice as a tracked user, so it gets into the groups of users for
    // which we need to query keys.
    machine.update_tracked_users([alice_id()]).await.unwrap();

    // Start a background task that will wait for the key query to finish
    // silently in the background.
    let machine_cloned = machine.clone();
    let wait = spawn(async move {
        let machine = machine_cloned;
        let user_devices =
            machine.get_user_devices(alice_id(), Some(Duration::from_secs(10))).await.unwrap();
        assert!(user_devices.devices().next().is_some());
    });

    // Let the background task work first.
    tokio::task::yield_now().await;

    // Create a key upload request and process it back immediately.
    let requests = machine.bootstrap_cross_signing(false).await.unwrap();

    let req = requests.upload_keys_req.expect("upload keys request should be there");
    let response = keys_upload_response();
    let mark_request_as_sent = machine.mark_request_as_sent(&req.request_id, &response);
    tokio::time::timeout(Duration::from_secs(5), mark_request_as_sent)
        .await
        .expect("no timeout")
        .expect("the underlying request has been marked as sent");

    // Answer the key query, so the background task completes immediately?
    let response = keys_query_response();
    let key_queries = machine.inner.identity_manager.users_for_key_query().await.unwrap();

    for (id, _) in key_queries {
        machine.mark_request_as_sent(&id, &response).await.unwrap();
    }

    // The waiting should successfully complete.
    wait.await.unwrap();
}

#[async_test]
async fn test_fix_incorrect_usage_of_backup_key_causing_decryption_errors() {
    let store = MemoryStore::new();

    let backup_decryption_key = BackupDecryptionKey::new();

    store
        .save_changes(Changes {
            backup_decryption_key: Some(backup_decryption_key.clone()),
            backup_version: Some("1".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap();

    // Some valid key data
    let data = json!({
       "algorithm": "m.megolm.v1.aes-sha2",
       "room_id": "!room:id",
       "sender_key": "FOvlmz18LLI3k/llCpqRoKT90+gFF8YhuL+v1YBXHlw",
       "session_id": "/2K+V777vipCxPZ0gpY9qcpz1DYaXwuMRIu0UEP0Wa0",
       "session_key": "AQAAAAAclzWVMeWBKH+B/WMowa3rb4ma3jEl6n5W4GCs9ue65CruzD3ihX+85pZ9hsV9Bf6fvhjp76WNRajoJYX0UIt7aosjmu0i+H+07hEQ0zqTKpVoSH0ykJ6stAMhdr6Q4uW5crBmdTTBIsqmoWsNJZKKoE2+ldYrZ1lrFeaJbjBIY/9ivle++74qQsT2dIKWPanKc9Q2Gl8LjESLtFBD9Fmt",
       "sender_claimed_keys": {
           "ed25519": "F4P7f1Z0RjbiZMgHk1xBCG3KC4/Ng9PmxLJ4hQ13sHA"
       },
       "forwarding_curve25519_key_chain": ["DBPC2zr6c9qimo9YRFK3RVr0Two/I6ODb9mbsToZN3Q", "bBc/qzZFOOKshMMT+i4gjS/gWPDoKfGmETs9yfw9430"]
    });

    let backed_up_room_key: BackedUpRoomKey = serde_json::from_value(data).unwrap();

    // Create the machine using `with_store` and without a call to
    // enable_backup_v1, like regenerate_olm would do
    let alice = OlmMachineBuilder::new(user_id(), alice_device_id())
        .with_crypto_store(store)
        .build()
        .await
        .unwrap();

    let exported_key = ExportedRoomKey::from_backed_up_room_key(
        owned_room_id!("!room:id"),
        "/2K+V777vipCxPZ0gpY9qcpz1DYaXwuMRIu0UEP0Wa0".into(),
        backed_up_room_key,
    );

    alice.store().import_exported_room_keys(vec![exported_key], |_, _| {}).await.unwrap();

    let (_, request) = alice.backup_machine().backup().await.unwrap().unwrap();

    let key_backup_data = request.rooms[&owned_room_id!("!room:id")]
        .sessions
        .get("/2K+V777vipCxPZ0gpY9qcpz1DYaXwuMRIu0UEP0Wa0")
        .unwrap()
        .deserialize()
        .unwrap();

    let ephemeral = key_backup_data.session_data.ephemeral.encode();
    let ciphertext = key_backup_data.session_data.ciphertext.encode();
    let mac = key_backup_data.session_data.mac.encode();

    // Prior to the fix for GHSA-9ggc-845v-gcgv, this would produce a
    // `Mac(MacError)`
    backup_decryption_key
        .decrypt_v1(&ephemeral, &mac, &ciphertext)
        .expect("The backed up key should be decrypted successfully");
}

#[async_test]
async fn test_olm_machine_with_custom_account() {
    let store = MemoryStore::new();
    let account = vodozemac::olm::Account::new();
    let curve_key = account.identity_keys().curve25519;

    let alice = OlmMachineBuilder::new(user_id(), alice_device_id())
        .with_crypto_store(store)
        .with_custom_account(Some(account))
        .build()
        .await
        .unwrap();

    assert_eq!(
        alice.identity_keys().curve25519,
        curve_key,
        "The Olm machine should have used the Account we provided"
    );
}

#[async_test]
async fn test_unsigned_decryption() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    // Share the room key for the first message.
    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), EncryptionSettings::default())
        .await
        .unwrap();
    let first_room_key_event = ToDeviceEvent::new(
        alice.user_id().to_owned(),
        to_device_requests_to_content(to_device_requests),
    );

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    // Save the first room key.
    let group_session = bob
        .store()
        .with_transaction(async |tr| {
            let res = bob
                .decrypt_to_device_event(
                    tr,
                    &first_room_key_event,
                    &mut Changes::default(),
                    &decryption_settings,
                )
                .await?;
            Ok(res)
        })
        .await
        .unwrap()
        .inbound_group_session;
    bob.store().save_inbound_group_sessions(&[group_session.unwrap()]).await.unwrap();

    // Encrypt first message.
    let first_message_text = "This is the original message";
    let first_message_content = RoomMessageEventContent::text_plain(first_message_text);
    let first_message_result =
        alice.encrypt_room_event(room_id, first_message_content).await.unwrap();

    let mut first_message_encrypted_event = json!({
        "event_id": "$message1",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "content": first_message_result.content,
    });
    let raw_encrypted_event = json_convert(&first_message_encrypted_event).unwrap();

    // Bob has the room key, so first message should be decrypted successfully.
    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
    let raw_decrypted_event =
        bob.decrypt_room_event(&raw_encrypted_event, room_id, &decryption_settings).await.unwrap();

    let decrypted_event = raw_decrypted_event.event.deserialize().unwrap();
    assert_let!(
        AnyTimelineEvent::MessageLike(AnyMessageLikeEvent::RoomMessage(first_message)) =
            decrypted_event
    );

    let first_message = first_message.as_original().unwrap();
    assert_eq!(first_message.content.body(), first_message_text);
    assert!(first_message.unsigned.relations.is_empty());

    assert!(raw_decrypted_event.unsigned_encryption_info.is_none());

    // Get a new room key, but don't give it to Bob yet.
    alice.discard_room_key(room_id).await.unwrap();
    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), EncryptionSettings::default())
        .await
        .unwrap();
    let second_room_key_event = ToDeviceEvent::new(
        alice.user_id().to_owned(),
        to_device_requests_to_content(to_device_requests),
    );

    // Encrypt a second message, an edit.
    let second_message_text = "This is the ~~original~~ edited message";
    let second_message_content =
        RoomMessageEventContent::text_plain(second_message_text).make_replacement(first_message);
    let second_message_result =
        alice.encrypt_room_event(room_id, second_message_content).await.unwrap();

    let second_message_encrypted_event = json!({
        "event_id": "$message2",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "content": second_message_result.content,
    });

    // Bundle the edit in the unsigned object of the first event.
    let relations = json!({
        "m.relations": {
            "m.replace": second_message_encrypted_event,
        },
    });
    first_message_encrypted_event.as_object_mut().unwrap().insert("unsigned".to_owned(), relations);
    let raw_encrypted_event = json_convert(&first_message_encrypted_event).unwrap();

    // Bob does not have the second room key, so second message should fail to
    // decrypt.
    let raw_decrypted_event =
        bob.decrypt_room_event(&raw_encrypted_event, room_id, &decryption_settings).await.unwrap();

    let decrypted_event = raw_decrypted_event.event.deserialize().unwrap();
    assert_let!(
        AnyTimelineEvent::MessageLike(AnyMessageLikeEvent::RoomMessage(first_message)) =
            decrypted_event
    );

    let first_message = first_message.as_original().unwrap();
    assert_eq!(first_message.content.body(), first_message_text);
    // Deserialization of the edit failed, but it was here.
    assert!(first_message.unsigned.relations.replace.is_none());
    assert!(first_message.unsigned.relations.has_replacement());

    let unsigned_encryption_info = raw_decrypted_event.unsigned_encryption_info.unwrap();
    assert_eq!(unsigned_encryption_info.len(), 1);
    let replace_encryption_result =
        unsigned_encryption_info.get(&UnsignedEventLocation::RelationsReplace).unwrap();
    assert_let!(
        UnsignedDecryptionResult::UnableToDecrypt(UnableToDecryptInfo {
            session_id: Some(second_room_key_session_id),
            reason: UnableToDecryptReason::MissingMegolmSession { withheld_code: None },
        }) = replace_encryption_result
    );

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    // Give Bob the second room key.
    let group_session = bob
        .store()
        .with_transaction(async |tr| {
            let res = bob
                .decrypt_to_device_event(
                    tr,
                    &second_room_key_event,
                    &mut Changes::default(),
                    &decryption_settings,
                )
                .await?;
            Ok(res)
        })
        .await
        .unwrap()
        .inbound_group_session
        .unwrap();
    assert_eq!(group_session.session_id(), second_room_key_session_id);
    bob.store().save_inbound_group_sessions(&[group_session]).await.unwrap();

    // Second message should decrypt now.
    let raw_decrypted_event =
        bob.decrypt_room_event(&raw_encrypted_event, room_id, &decryption_settings).await.unwrap();

    let decrypted_event = raw_decrypted_event.event.deserialize().unwrap();
    assert_let!(
        AnyTimelineEvent::MessageLike(AnyMessageLikeEvent::RoomMessage(first_message)) =
            decrypted_event
    );

    let first_message = first_message.as_original().unwrap();
    assert_eq!(first_message.content.body(), first_message_text);
    let replace = first_message.unsigned.relations.replace.as_ref().unwrap();
    assert_let!(Some(Relation::Replacement(replace_content)) = &replace.content.relates_to);
    assert_eq!(replace_content.new_content.msgtype.body(), second_message_text);

    let unsigned_encryption_info = raw_decrypted_event.unsigned_encryption_info.unwrap();
    assert_eq!(unsigned_encryption_info.len(), 1);
    let replace_encryption_result =
        unsigned_encryption_info.get(&UnsignedEventLocation::RelationsReplace).unwrap();
    assert_matches!(replace_encryption_result, UnsignedDecryptionResult::Decrypted(_));

    // Get a new room key again, but don't give it to Bob yet.
    alice.discard_room_key(room_id).await.unwrap();
    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), EncryptionSettings::default())
        .await
        .unwrap();
    let third_room_key_event = ToDeviceEvent::new(
        alice.user_id().to_owned(),
        to_device_requests_to_content(to_device_requests),
    );

    // Encrypt a third message, a thread event.
    let third_message_text = "This a reply in a thread";
    let third_message_content = RoomMessageEventContent::text_plain(third_message_text)
        .make_for_thread(first_message, ReplyWithinThread::No, AddMentions::No);
    let third_message_result =
        alice.encrypt_room_event(room_id, third_message_content).await.unwrap();

    let third_message_encrypted_event = json!({
        "event_id": "$message3",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "content": third_message_result.content,
        "room_id": room_id,
    });

    // Bundle the edit in the unsigned object of the first event.
    let relations = json!({
        "m.relations": {
            "m.replace": second_message_encrypted_event,
            "m.thread": {
                "latest_event": third_message_encrypted_event,
                "count": 1,
                "current_user_participated": true,
            }
        },
    });
    first_message_encrypted_event.as_object_mut().unwrap().insert("unsigned".to_owned(), relations);
    let raw_encrypted_event = json_convert(&first_message_encrypted_event).unwrap();

    // Bob does not have the third room key, so third message should fail to
    // decrypt.
    let raw_decrypted_event =
        bob.decrypt_room_event(&raw_encrypted_event, room_id, &decryption_settings).await.unwrap();

    let decrypted_event = raw_decrypted_event.event.deserialize().unwrap();
    assert_let!(
        AnyTimelineEvent::MessageLike(AnyMessageLikeEvent::RoomMessage(first_message)) =
            decrypted_event
    );

    let first_message = first_message.as_original().unwrap();
    assert_eq!(first_message.content.body(), first_message_text);
    assert!(first_message.unsigned.relations.replace.is_some());
    // Deserialization of the thread event succeeded, but it is still encrypted.
    let thread = first_message.unsigned.relations.thread.as_ref().unwrap();
    assert_matches!(
        thread.latest_event.deserialize(),
        Ok(AnySyncMessageLikeEvent::RoomEncrypted(_))
    );

    let unsigned_encryption_info = raw_decrypted_event.unsigned_encryption_info.unwrap();
    assert_eq!(unsigned_encryption_info.len(), 2);
    let replace_encryption_result =
        unsigned_encryption_info.get(&UnsignedEventLocation::RelationsReplace).unwrap();
    assert_matches!(replace_encryption_result, UnsignedDecryptionResult::Decrypted(_));
    let thread_encryption_result =
        unsigned_encryption_info.get(&UnsignedEventLocation::RelationsThreadLatestEvent).unwrap();
    assert_let!(
        UnsignedDecryptionResult::UnableToDecrypt(UnableToDecryptInfo {
            session_id: Some(third_room_key_session_id),
            reason: UnableToDecryptReason::MissingMegolmSession { withheld_code: None },
        }) = thread_encryption_result
    );

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    // Give Bob the third room key.
    let group_session = bob
        .store()
        .with_transaction(async |tr| {
            let res = bob
                .decrypt_to_device_event(
                    tr,
                    &third_room_key_event,
                    &mut Changes::default(),
                    &decryption_settings,
                )
                .await?;
            Ok(res)
        })
        .await
        .unwrap()
        .inbound_group_session
        .unwrap();
    assert_eq!(group_session.session_id(), third_room_key_session_id);
    bob.store().save_inbound_group_sessions(&[group_session]).await.unwrap();

    // Third message should decrypt now.
    let raw_decrypted_event =
        bob.decrypt_room_event(&raw_encrypted_event, room_id, &decryption_settings).await.unwrap();

    let decrypted_event = raw_decrypted_event.event.deserialize().unwrap();
    assert_let!(
        AnyTimelineEvent::MessageLike(AnyMessageLikeEvent::RoomMessage(first_message)) =
            decrypted_event
    );

    let first_message = first_message.as_original().unwrap();
    assert_eq!(first_message.content.body(), first_message_text);
    assert!(first_message.unsigned.relations.replace.is_some());
    let thread = &first_message.unsigned.relations.thread.as_ref().unwrap();
    assert_let!(
        Ok(AnySyncMessageLikeEvent::RoomMessage(third_message)) = thread.latest_event.deserialize()
    );
    let third_message = third_message.as_original().unwrap();
    assert_eq!(third_message.content.body(), third_message_text);

    let unsigned_encryption_info = raw_decrypted_event.unsigned_encryption_info.unwrap();
    assert_eq!(unsigned_encryption_info.len(), 2);
    let replace_encryption_result =
        unsigned_encryption_info.get(&UnsignedEventLocation::RelationsReplace).unwrap();
    assert_matches!(replace_encryption_result, UnsignedDecryptionResult::Decrypted(_));
    let thread_encryption_result =
        unsigned_encryption_info.get(&UnsignedEventLocation::RelationsThreadLatestEvent).unwrap();
    assert_matches!(thread_encryption_result, UnsignedDecryptionResult::Decrypted(_));
}

#[async_test]
async fn test_mark_all_tracked_users_as_dirty() {
    let store = MemoryStore::new();
    let account = vodozemac::olm::Account::new();

    // Put some tracked users
    let damir = user_id!("@damir:localhost");
    let ben = user_id!("@ben:localhost");
    let ivan = user_id!("@ivan:localhost");

    // Mark them as not dirty.
    store.save_tracked_users(&[(damir, false), (ben, false), (ivan, false)]).await.unwrap();

    // Let's imagine the migration has been done: this is useful so that tracked
    // users are not marked as dirty when creating the `OlmMachine`.
    store
        .set_custom_value(OlmMachine::key_for_has_migrated_verification_latch(), vec![0])
        .await
        .unwrap();

    let alice = OlmMachineBuilder::new(user_id(), alice_device_id())
        .with_crypto_store(store)
        .with_custom_account(Some(account))
        .build()
        .await
        .unwrap();

    // All users are marked as not dirty.
    alice.store().load_tracked_users().await.unwrap().iter().for_each(|tracked_user| {
        assert!(tracked_user.dirty.not());
    });

    // Now, mark all tracked users as dirty.
    alice.mark_all_tracked_users_as_dirty().await.unwrap();

    // All users are now marked as dirty.
    alice.store().load_tracked_users().await.unwrap().iter().for_each(|tracked_user| {
        assert!(tracked_user.dirty);
    });
}

#[async_test]
async fn test_verified_latch_migration() {
    let store = MemoryStore::new();
    let account = vodozemac::olm::Account::new();

    // put some tracked users
    let bob_id = user_id!("@bob:localhost");
    let carol_id = user_id!("@carol:localhost");

    // Mark them as not dirty
    let to_track_not_dirty = vec![(bob_id, false), (carol_id, false)];
    store.save_tracked_users(&to_track_not_dirty).await.unwrap();

    let alice = OlmMachineBuilder::new(user_id(), alice_device_id())
        .with_crypto_store(store)
        .with_custom_account(Some(account))
        .build()
        .await
        .unwrap();

    let alice_store = alice.store();

    // A migration should have occurred and all users should be marked as dirty
    alice_store.load_tracked_users().await.unwrap().iter().for_each(|tu| {
        assert!(tu.dirty);
    });

    // Ensure it does so only once
    alice_store.save_tracked_users(&to_track_not_dirty).await.unwrap();

    OlmMachine::migration_post_verified_latch_support(alice_store, alice.identity_manager())
        .await
        .unwrap();

    // Migration already done, so user should not be marked as dirty
    alice_store.load_tracked_users().await.unwrap().iter().for_each(|tu| {
        assert!(!tu.dirty);
    });
}

/// Sign the given device keys with the machine's own self-signing key.
async fn cross_sign_device_keys(machine: &OlmMachine, device_keys: &mut DeviceKeys) {
    let private_identity = machine.store().private_identity();
    let private_identity = private_identity.lock().await;
    let self_signing = private_identity.self_signing_key.lock().await;
    self_signing.as_ref().unwrap().sign_device(device_keys).unwrap();
}

#[async_test]
async fn test_has_other_devices_to_verify_against() {
    let machine = OlmMachine::new(user_id(), alice_device_id()).await;

    // Without a cross-signing identity there is nothing to verify against.
    let devices = machine.get_user_devices(user_id(), None).await.unwrap();
    assert!(!devices.has_other_devices_to_verify_against());

    // Bootstrap cross-signing and feed the public keys back in, so that our
    // own device becomes cross-signed.
    let bootstrap_requests = machine.bootstrap_cross_signing(false).await.unwrap();
    let kq_response = bootstrap_requests_to_keys_query_response(bootstrap_requests);
    machine.receive_keys_query_response(&TransactionId::new(), &kq_response).await.unwrap();

    let devices = machine.get_user_devices(user_id(), None).await.unwrap();
    let own_device = devices.get(alice_device_id()).unwrap();
    assert!(own_device.is_cross_signed_by_owner());
    // Our own device is cross-signed, but it is not a device we can verify
    // against.
    assert!(!devices.has_other_devices_to_verify_against());

    let own_device_keys = own_device.as_device_keys().clone();

    // A cross-signed dehydrated device is not a candidate either.
    let mut dehydrated_device_keys = Account::new_dehydrated(user_id()).device_keys();
    cross_sign_device_keys(&machine, &mut dehydrated_device_keys).await;

    let kq_response = ruma_response_from_json(&json!({
        "device_keys": { user_id(): {
            own_device_keys.device_id.clone(): &own_device_keys,
            dehydrated_device_keys.device_id.clone(): &dehydrated_device_keys,
        }}
    }));
    machine.receive_keys_query_response(&TransactionId::new(), &kq_response).await.unwrap();

    let devices = machine.get_user_devices(user_id(), None).await.unwrap();
    assert!(!devices.has_other_devices_to_verify_against());

    // A cross-signed regular device is a candidate.
    let mut other_device_keys =
        Account::with_device_id(user_id(), device_id!("OTHERDEVICE")).device_keys();
    cross_sign_device_keys(&machine, &mut other_device_keys).await;

    let kq_response = ruma_response_from_json(&json!({
        "device_keys": { user_id(): {
            own_device_keys.device_id.clone(): &own_device_keys,
            other_device_keys.device_id.clone(): &other_device_keys,
        }}
    }));
    machine.receive_keys_query_response(&TransactionId::new(), &kq_response).await.unwrap();

    let devices = machine.get_user_devices(user_id(), None).await.unwrap();
    assert!(devices.has_other_devices_to_verify_against());
}

/// The sticky marker of MSC4354 is on the encrypted envelope and decryption
/// carries it over to the plaintext event.
#[async_test]
async fn test_megolm_decryption_keeps_the_sticky_marker() {
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    let room_id = room_id!("!test:example.org");

    let to_device_requests = alice
        .share_room_key(room_id, iter::once(bob.user_id()), EncryptionSettings::default())
        .await
        .unwrap();
    let event = ToDeviceEvent::new(
        alice.user_id().to_owned(),
        to_device_requests_to_content(to_device_requests),
    );

    let decryption_settings =
        DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };

    let group_session = bob
        .store()
        .with_transaction(async |tr| {
            let res = bob
                .decrypt_to_device_event(tr, &event, &mut Changes::default(), &decryption_settings)
                .await?;
            Ok(res)
        })
        .await
        .unwrap()
        .inbound_group_session
        .unwrap();
    bob.store().save_inbound_group_sessions(std::slice::from_ref(&group_session)).await.unwrap();

    let content = RoomMessageEventContent::text_plain("I am sticky");
    let result = alice
        .encrypt_room_event(room_id, AnyMessageLikeEventContent::RoomMessage(content))
        .await
        .unwrap();

    let sticky = json!({ "duration_ms": 600_000 });
    let event = json!({
        "event_id": "$xxxxx:example.org",
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "sender": alice.user_id(),
        "type": "m.room.encrypted",
        "content": result.content,
        "msc4354_sticky": sticky,
    });
    let event = json_convert(&event).unwrap();

    let decryption_result =
        bob.try_decrypt_room_event(&event, room_id, &decryption_settings).await.unwrap();
    assert_let!(RoomEventDecryptionResult::Decrypted(decrypted_event) = decryption_result);

    let marker = decrypted_event.event.get_field::<serde_json::Value>("msc4354_sticky").unwrap();
    assert_eq!(marker, Some(sticky));
    // The stable name is only carried over when the envelope used it.
    assert_eq!(decrypted_event.event.get_field::<serde_json::Value>("sticky").unwrap(), None);
}

// Changed for Dirac: reading the verification queue leaves a key query in
// flight as it is, so that its response marks its users as up to date.
#[async_test]
async fn test_verification_requests_leave_a_key_query_in_flight() {
    let own_user = user_id!("@alice:example.org");
    let machine = OlmMachine::new(own_user, device_id!("ALICEDEVICE")).await;
    let in_flight = machine
        .outgoing_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|request| matches!(request.request(), AnyOutgoingRequest::KeysQuery(_)))
        .expect("our own keys are asked for");

    assert!(machine.outgoing_verification_requests().is_empty());

    let mut response = KeysQueryResponse::new();
    response.device_keys.insert(own_user.to_owned(), BTreeMap::new());
    machine.mark_request_as_sent(in_flight.request_id(), &response).await.unwrap();
    let tracked = machine.store().load_tracked_users().await.unwrap();
    assert!(
        tracked.iter().any(|user| user.user_id == own_user && !user.dirty),
        "the response to the query in flight marks the user as up to date"
    );
}

// Changed for Dirac: a first identity set up after an earlier reset attempt,
// whose keys may have reached the homeserver, keeps that attempt's keys: they
// may be the only private keys of the identity the homeserver has. The newer
// setup closes the earlier attempt, so that only a verification puts its
// keys in use.
#[async_test]
async fn test_first_identity_keeps_the_keys_of_an_earlier_reset() {
    use crate::identity_archive::{AttemptState, Status};

    let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICEDEVICE")).await;
    let reset = machine.reset_cross_signing().await.unwrap();
    let kept_key = reset.master_key().unwrap().to_base64();
    reset.keep().await.unwrap();

    let requests = machine.bootstrap_cross_signing(false).await.unwrap();
    let uploaded = requests.upload_signing_keys_req.master_key.as_ref().unwrap();
    let uploaded = uploaded.get_first_key_and_id().unwrap().1.to_base64();

    let installed = machine.installed_master_key().await.unwrap();
    assert_eq!(installed, uploaded);
    assert_ne!(installed, kept_key);
    let archived = machine.archived_identities().await.unwrap();
    assert!(archived.contains(&(kept_key.clone(), Status::Pending)), "{archived:?}");
    assert!(archived.contains(&(installed.clone(), Status::Pending)), "{archived:?}");
    let state = machine.identity_archive_state().await.unwrap();
    assert_eq!(state.attempt, Some(AttemptState::Dispatched), "the setup's attempt is open");
    assert_eq!(state.generation, 2);
    assert!(machine.awaits_own_identity().await.unwrap());
}

// Changed for Dirac: keys imported over an installed identity of another
// identity archive the installed one as retired by the import, and the
// imported one is the active identity.
#[async_test]
async fn test_imported_keys_keep_the_identity_they_replace() {
    use crate::identity_archive::{RetiredBy, Status};

    let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICEDEVICE")).await;
    machine.bootstrap_cross_signing(false).await.unwrap();
    let replaced = machine.installed_master_key().await.unwrap();

    let other = OlmMachine::new(user_id!("@alice:example.org"), device_id!("OTHERDEVICE")).await;
    other.bootstrap_cross_signing(false).await.unwrap();
    let bundle = other.store().export_secrets_bundle().await.unwrap();
    let imported = other.installed_master_key().await.unwrap();

    machine.store().import_secrets_bundle(&bundle).await.unwrap();
    assert_eq!(machine.installed_master_key().await.unwrap(), imported);
    let archived = machine.archived_identities().await.unwrap();
    assert!(
        archived.contains(&(replaced, Status::Retired { by: RetiredBy::Import })),
        "{archived:?}"
    );
    assert!(archived.contains(&(imported, Status::Active)), "{archived:?}");
}

// Changed for Dirac: an answer to a key query sent before a reset attempt of
// our own identity began serves what the homeserver had before it. Even if it
// serves an identity this device did not make, it neither ends the attempt
// nor puts that identity in the store, and our keys are asked for again.
#[async_test]
async fn test_answer_asked_for_before_a_reset_leaves_its_attempt_open() {
    use crate::identity_archive::AttemptState;

    let own_user = user_id!("@alice:example.org");
    let machine = OlmMachine::new(own_user, device_id!("ALICEDEVICE")).await;
    let asked_before = machine
        .outgoing_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|request| matches!(request.request(), AnyOutgoingRequest::KeysQuery(_)))
        .expect("our own keys are asked for");

    let other = OlmMachine::new(own_user, device_id!("OTHERDEVICE")).await;
    let theirs = other.bootstrap_cross_signing(false).await.unwrap().upload_signing_keys_req;
    let reset = machine.reset_cross_signing().await.unwrap();
    assert!(reset.keep().await.unwrap().is_some());

    let response: KeysQueryResponse = ruma_response_from_json(&json!({
        "device_keys": { own_user: {} },
        "master_keys": { own_user: theirs.master_key },
        "self_signing_keys": { own_user: theirs.self_signing_key },
        "user_signing_keys": { own_user: theirs.user_signing_key },
    }));
    machine.mark_request_as_sent(asked_before.request_id(), &response).await.unwrap();

    let state = machine.identity_archive_state().await.unwrap();
    assert_eq!(state.attempt, Some(AttemptState::Dispatched), "the attempt stays open");
    assert!(machine.get_identity(own_user, None).await.unwrap().is_none());
    let asked_again = machine.outgoing_requests().await.unwrap().into_iter().any(|request| {
        matches!(request.request(), AnyOutgoingRequest::KeysQuery(query)
            if query.device_keys.contains_key(own_user))
    });
    assert!(asked_again, "our keys are asked for again");
}

/// Changed for Dirac: a sender found for a session after it was read is saved
/// with the copy stored since, not over it: an earlier index an import stored
/// meanwhile stays.
#[async_test]
async fn test_sender_found_later_keeps_an_index_stored_meanwhile() {
    use crate::olm::InboundGroupSession;

    let alice = Account::with_device_id(alice_id(), alice_device_id());
    let bob = OlmMachine::new(user_id(), bob_device_id()).await;
    bob.store().save_device_data(&[DeviceData::from_account(&alice)]).await.unwrap();
    let room_id = room_id!("!test:example.org");

    let mut outbound = GroupSession::new(SessionConfig::version_1());
    let key0 = outbound.session_key();
    for _ in 0..5 {
        outbound.encrypt("ratchet on");
    }
    let session = |key: &vodozemac::megolm::SessionKey| {
        InboundGroupSession::new(
            alice.identity_keys.curve25519,
            alice.identity_keys.ed25519,
            room_id,
            key,
            SenderData::unknown(),
            None,
            crate::types::EventEncryptionAlgorithm::MegolmV1AesSha2,
            None,
            false,
        )
        .unwrap()
    };
    let key5 = outbound.session_key();
    let read = session(&key5);
    bob.store().save_inbound_group_sessions(&[read.clone()]).await.unwrap();
    // While the sender of the copy read is looked up, the earlier index is
    // stored.
    bob.store().save_inbound_group_sessions(&[session(&key0)]).await.unwrap();

    let sender_data = bob.get_or_update_sender_data(&read, alice_id()).await.unwrap();
    assert!(sender_data.compare_trust_level(&SenderData::unknown()).is_gt());
    let stored = bob.store().get_inbound_group_session(room_id, read.session_id()).await;
    let stored = stored.unwrap().unwrap();
    assert_eq!(stored.first_known_index(), 0, "the earlier index stays");
    assert!(stored.sender_data.compare_trust_level(&SenderData::unknown()).is_gt());
}

/// Changed for Dirac: a device signed out and signed in again under the same
/// ID, whose new key the stored device refuses, is forgotten when asked, and
/// the next answer takes it in as a new device with no local trust; a device
/// stored with the key served, and this device, are not forgotten.
#[async_test]
async fn test_a_device_whose_key_changed_is_forgotten_when_asked() {
    let alice = OlmMachine::new(alice_id(), alice_device_id()).await;
    let bob = user_id();
    let device_id = device_id!("BOBPHONE");
    let old = DeviceData::from_account(&Account::with_device_id(bob, device_id));
    let new = DeviceData::from_account(&Account::with_device_id(bob, device_id));
    let new_key = new.ed25519_key().unwrap();
    assert_ne!(old.ed25519_key(), Some(new_key));
    let serve = |device: &DeviceData| {
        let response: KeysQueryResponse = ruma_response_from_json(&json!({
            "device_keys": { bob: { device_id: device.as_device_keys() } },
        }));
        response
    };
    let answer = |device: &DeviceData| {
        let response = serve(device);
        let alice = &alice;
        async move {
            let (request_id, _) = alice.query_keys_for_users([bob]);
            alice.mark_request_as_sent(&request_id, &response).await.unwrap();
        }
    };
    let stored_key = || async {
        alice
            .get_device(bob, device_id, None)
            .await
            .unwrap()
            .and_then(|device| device.ed25519_key())
    };

    answer(&old).await;
    alice
        .get_device(bob, device_id, None)
        .await
        .unwrap()
        .unwrap()
        .set_local_trust(LocalTrust::Verified)
        .await
        .unwrap();
    answer(&new).await;
    assert_eq!(stored_key().await, old.ed25519_key(), "the changed key is refused");

    let old_key = old.ed25519_key().unwrap();
    assert!(
        !alice.forget_device_with_changed_keys(bob, device_id, old_key).await.unwrap(),
        "a device stored with the key served stays"
    );
    assert!(alice.forget_device_with_changed_keys(bob, device_id, new_key).await.unwrap());
    assert_eq!(stored_key().await, None, "forgotten");
    assert!(!alice.forget_device_with_changed_keys(bob, device_id, new_key).await.unwrap());
    let asked = alice.outgoing_requests().await.unwrap().into_iter().any(|request| {
        matches!(request.request(), AnyOutgoingRequest::KeysQuery(query)
            if query.device_keys.contains_key(bob))
    });
    assert!(asked, "its keys are asked for again");

    answer(&new).await;
    assert_eq!(stored_key().await, Some(new_key), "taken in as a new device");
    let device = alice.get_device(bob, device_id, None).await.unwrap().unwrap();
    assert_eq!(device.local_trust_state(), LocalTrust::Unset, "no trust carries over");

    let own = alice.identity_keys().ed25519;
    assert!(
        !alice
            .forget_device_with_changed_keys(alice.user_id(), alice.device_id(), own)
            .await
            .unwrap()
    );
    assert!(alice.get_device(alice.user_id(), alice.device_id(), None).await.unwrap().is_some());
}

/// Changed for Dirac: signs a machine with the identity it holds the keys
/// of, as its own store then has it.
async fn sign_own_device(machine: &OlmMachine) {
    let device = DeviceData::from_machine_test_helper(machine).await.unwrap();
    let mut keys = device.as_device_keys().to_owned();
    let private = machine.store().private_identity().lock().await.clone();
    private.sign_device_keys(&mut keys).await.unwrap();
    machine.store().save_device_data(&[DeviceData::try_from(&keys).unwrap()]).await.unwrap();
}

/// Changed for Dirac: all verified devices of an account derive the same key
/// for application data, and no other: not a device the user did not verify,
/// one that has no private keys, or one whose keys are those of an identity
/// the account does not have anymore.
#[async_test]
async fn test_app_data_keys_are_the_same_on_verified_devices_alone() {
    const EVENT: &str = "org.example.settings";
    let (alice, bob) =
        get_machine_pair_with_setup_sessions_test_helper(alice_id(), user_id(), false).await;
    let nobody = OlmMachine::new(alice.user_id(), "NEW_MACHINE".into()).await;
    assert_eq!(nobody.app_data_key(EVENT, 1).await.unwrap().unwrap_err(), NoAppDataKey::NoIdentity);

    setup_cross_signing_for_machine_test_helper(&alice, &bob).await;
    sign_own_device(&alice).await;
    sign_own_device(&bob).await;
    let key = alice.app_data_key(EVENT, 1).await.unwrap().unwrap();
    assert_eq!(key.secret(), alice.app_data_key(EVENT, 1).await.unwrap().unwrap().secret());
    let own = alice.get_identity(alice.user_id(), None).await.unwrap().unwrap().own().unwrap();
    let public = own.self_signing_key().get_first_key().unwrap().to_base64();
    assert_eq!(key.identity(), public);
    assert!(!format!("{key:?}").contains(&format!("{:?}", key.secret())), "{key:?}");
    for (machine, event, version) in [(&alice, EVENT, 2), (&alice, "other", 1), (&bob, EVENT, 1)] {
        let other = machine.app_data_key(event, version).await.unwrap().unwrap();
        assert_ne!(other.secret(), key.secret());
    }

    // Another device of hers: first it knows the identity alone, then it has
    // the subkeys without a verification, then all of it, and then it is
    // signed.
    let second = alice_without_keys(&alice, "ADDITIONAL_MACHINE").await;
    let why = async || second.app_data_key(EVENT, 1).await.unwrap().unwrap_err();
    assert_eq!(why().await, NoAppDataKey::Unverified);
    let all = alice.export_cross_signing_keys().await.unwrap().unwrap();
    let subkeys = CrossSigningKeyExport {
        master_key: None,
        self_signing_key: all.self_signing_key.clone(),
        user_signing_key: all.user_signing_key.clone(),
    };
    second.import_cross_signing_keys(subkeys).await.unwrap();
    sign_own_device(&second).await;
    assert_eq!(why().await, NoAppDataKey::Unverified, "whoever made the identity signed it");
    second.import_cross_signing_keys(all).await.unwrap();
    assert_eq!(second.app_data_key(EVENT, 1).await.unwrap().unwrap().secret(), key.secret());
    let unsigned = DeviceData::from_machine_test_helper(&second).await.unwrap();
    second.store().save_device_data(&[unsigned]).await.unwrap();
    assert_eq!(why().await, NoAppDataKey::Unverified, "not signed by it");

    // Verified by the user, before the private keys came.
    let third = alice_without_keys(&alice, "THIRD_MACHINE").await;
    let own = third.get_identity(third.user_id(), None).await.unwrap().unwrap().own().unwrap();
    own.mark_as_verified();
    let mut changes = Changes::default();
    changes.identities.changed.push(crate::UserIdentityData::Own(own.inner.clone()));
    third.store().save_changes(changes).await.unwrap();
    let device = DeviceData::from_machine_test_helper(&third).await.unwrap();
    let mut keys = device.as_device_keys().to_owned();
    let private = alice.store().private_identity().lock().await.clone();
    private.sign_device_keys(&mut keys).await.unwrap();
    third.store().save_device_data(&[DeviceData::try_from(&keys).unwrap()]).await.unwrap();
    assert_eq!(third.app_data_key(EVENT, 1).await.unwrap().unwrap_err(), NoAppDataKey::MissingKey);

    // A reset gives another key, and the old one is no key anymore.
    alice.bootstrap_cross_signing(true).await.unwrap();
    sign_own_device(&alice).await;
    let new = alice.app_data_key(EVENT, 1).await.unwrap().unwrap();
    assert_ne!(new.secret(), key.secret());
    assert_ne!(new.identity(), key.identity());
}
