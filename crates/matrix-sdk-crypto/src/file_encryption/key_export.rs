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
    future::Future,
    io::{Cursor, Read, Seek, SeekFrom},
};

use byteorder::{BigEndian, ReadBytesExt};
use rand::{Rng, rng};
use serde_json::Error as SerdeError;
use thiserror::Error;
use vodozemac::{base64_decode, base64_encode};
use zeroize::Zeroize;

use crate::{
    ciphers::{AesHmacSha2Key, IV_SIZE, KEY_SIZE, MAC_SIZE, SALT_SIZE},
    olm::ExportedRoomKey,
};

const VERSION: u8 = 1;

const HEADER: &str = "-----BEGIN MEGOLM SESSION DATA-----";
const FOOTER: &str = "-----END MEGOLM SESSION DATA-----";

/// Error representing a failure during key export or import.
#[derive(Error, Debug)]
pub enum KeyExportError {
    /// The key export doesn't contain valid headers.
    #[error("Invalid or missing key export headers.")]
    InvalidHeaders,
    /// The key export has been encrypted with an unsupported version.
    #[error("The key export has been encrypted with an unsupported version.")]
    UnsupportedVersion,
    /// The MAC of the encrypted payload is invalid.
    #[error("The MAC of the encrypted payload is invalid.")]
    InvalidMac,
    /// The decrypted key export isn't valid UTF-8.
    #[error(transparent)]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    /// The decrypted key export doesn't contain valid JSON.
    #[error(transparent)]
    Json(#[from] SerdeError),
    /// The key export string isn't valid base64.
    #[error(transparent)]
    Decode(#[from] vodozemac::Base64DecodeError),
    /// The key export doesn't all the required fields.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The key derivation given to [`encrypt_room_key_export_with`] or
    /// [`decrypt_room_key_export_with`] failed, or gave a key of the wrong
    /// size.
    #[error("The key derivation failed: {0}")]
    KeyDerivation(String),
}

/// Try to decrypt a reader into a list of exported room keys.
///
/// # Arguments
///
/// - `passphrase` - The passphrase that was used to encrypt the exported keys.
///
/// # Examples
///
/// ```no_run
/// # use std::io::Cursor;
/// # use matrix_sdk_crypto::{OlmMachine, decrypt_room_key_export};
/// # use ruma::{device_id, user_id};
/// # let alice = user_id!("@alice:example.org");
/// # async {
/// # let machine = OlmMachine::new(&alice, device_id!("DEVICEID")).await;
/// # let export = Cursor::new("".to_owned());
/// let exported_keys = decrypt_room_key_export(export, "1234").unwrap();
/// machine.store().import_room_keys(exported_keys, None, |_, _| {}).await.unwrap();
/// # };
/// ```
pub fn decrypt_room_key_export(
    input: impl Read,
    passphrase: &str,
) -> Result<Vec<ExportedRoomKey>, KeyExportError> {
    let payload = armored_payload(input)?;
    let decrypted = decrypt_helper(&payload, passphrase)?;

    parse_exported_keys(decrypted)
}

/// Try to decrypt a reader into a list of exported room keys, with a key
/// derivation of the caller's.
///
/// This is [`decrypt_room_key_export`] for a caller that expands the
/// passphrase itself, for example with the platform's own implementation of
/// PBKDF2 where running 500,000 rounds of it on the caller's thread would
/// stall it.
///
/// # Arguments
///
/// - `derive` - Given the salt and the number of rounds the export names,
///   returns the 64 bytes that PBKDF2 with HMAC-SHA-512 makes of the
///   passphrase with them, as the [spec] describes for key exports.
///
/// [spec]: https://spec.matrix.org/v1.8/client-server-api/#key-exports
pub async fn decrypt_room_key_export_with<D, F>(
    input: impl Read,
    derive: D,
) -> Result<Vec<ExportedRoomKey>, KeyExportError>
where
    D: FnOnce(Vec<u8>, u32) -> F,
    F: Future<Output = Result<Vec<u8>, String>>,
{
    let payload = armored_payload(input)?;
    let payload = Payload::parse(&payload)?;
    let key = derived_key(derive(payload.salt.to_vec(), payload.rounds).await)?;
    let decrypted = payload.decrypt(&key)?;

    parse_exported_keys(decrypted)
}

/// The base64 payload of a key export, without its header and footer.
fn armored_payload(mut input: impl Read) -> Result<String, KeyExportError> {
    let mut x: String = String::new();

    input.read_to_string(&mut x)?;

    if !(x.trim_start().starts_with(HEADER) && x.trim_end().ends_with(FOOTER)) {
        return Err(KeyExportError::InvalidHeaders);
    }

    Ok(x.lines().filter(|l| !(l.starts_with(HEADER) || l.starts_with(FOOTER))).collect())
}

fn parse_exported_keys(mut decrypted: String) -> Result<Vec<ExportedRoomKey>, KeyExportError> {
    let ret = serde_json::from_str(&decrypted);

    decrypted.zeroize();

    Ok(ret?)
}

/// Checks what a caller's key derivation gave, and makes the key of it.
fn derived_key(derived: Result<Vec<u8>, String>) -> Result<AesHmacSha2Key, KeyExportError> {
    let mut derived = derived.map_err(KeyExportError::KeyDerivation)?;
    let expanded: Result<&[u8; KEY_SIZE * 2], _> = derived.as_slice().try_into();
    let key = match expanded {
        Ok(expanded) => Ok(AesHmacSha2Key::from_expanded_passphrase(expanded)),
        Err(_) => Err(KeyExportError::KeyDerivation(format!(
            "expected {} bytes, got {}",
            KEY_SIZE * 2,
            derived.len()
        ))),
    };

    derived.zeroize();

    key
}

/// Encrypt the list of exported room keys using the given passphrase.
///
/// # Arguments
///
/// - `keys` - A list of sessions that should be encrypted.
/// - `passphrase` - The passphrase that will be used to encrypt the exported
///   room keys.
///
/// - `rounds` - The number of rounds that should be used for the key derivation
///   when the passphrase gets turned into an AES key. More rounds are
///   increasingly computationally intensive and as such help against
///   brute-force attacks. Should be at least `10_000`, while values in the
///   `100_000` ranges should be preferred.
///
/// # Panics
///
/// This method will panic if it can't get enough randomness from the OS to
/// encrypt the exported keys securely.
///
/// # Examples
///
/// ```no_run
/// # use matrix_sdk_crypto::{OlmMachine, encrypt_room_key_export};
/// # use ruma::{device_id, user_id, room_id};
/// # let alice = user_id!("@alice:example.org");
/// # async {
/// # let machine = OlmMachine::new(&alice, device_id!("DEVICEID")).await;
/// let room_id = room_id!("!test:localhost");
/// let exported_keys = machine.store().export_room_keys(|s| s.room_id() == room_id).await.unwrap();
/// let encrypted_export = encrypt_room_key_export(&exported_keys, "1234", 1);
/// # };
/// ```
pub fn encrypt_room_key_export(
    keys: &[ExportedRoomKey],
    passphrase: &str,
    rounds: u32,
) -> Result<String, SerdeError> {
    let mut plaintext = serde_json::to_string(keys)?.into_bytes();
    let ciphertext = encrypt_helper(&plaintext, passphrase, rounds);

    plaintext.zeroize();

    Ok([HEADER.to_owned(), ciphertext, FOOTER.to_owned()].join("\n"))
}

/// Encrypt the list of exported room keys, with a key derivation of the
/// caller's.
///
/// This is [`encrypt_room_key_export`] for a caller that expands the
/// passphrase itself, for example with the platform's own implementation of
/// PBKDF2 where running many rounds of it on the caller's thread would stall
/// it.
///
/// # Arguments
///
/// - `keys` - A list of sessions that should be encrypted.
///
/// - `rounds` - The number of rounds of the key derivation, as for
///   [`encrypt_room_key_export`].
///
/// - `derive` - Given a new random salt and `rounds`, returns the 64 bytes
///   that PBKDF2 with HMAC-SHA-512 makes of the passphrase with them, as the
///   [spec] describes for key exports.
///
/// # Panics
///
/// This method will panic if it can't get enough randomness from the OS to
/// encrypt the exported keys securely.
///
/// [spec]: https://spec.matrix.org/v1.8/client-server-api/#key-exports
pub async fn encrypt_room_key_export_with<D, F>(
    keys: &[ExportedRoomKey],
    rounds: u32,
    derive: D,
) -> Result<String, KeyExportError>
where
    D: FnOnce(Vec<u8>, u32) -> F,
    F: Future<Output = Result<Vec<u8>, String>>,
{
    let salt = new_salt();
    let key = derived_key(derive(salt.to_vec(), rounds).await)?;

    let mut plaintext = serde_json::to_string(keys)?.into_bytes();
    let ciphertext = encrypt_with_key(&plaintext, &key, &salt, rounds);

    plaintext.zeroize();

    Ok([HEADER.to_owned(), ciphertext, FOOTER.to_owned()].join("\n"))
}

fn new_salt() -> [u8; SALT_SIZE] {
    let mut salt = [0u8; SALT_SIZE];
    let mut rng = rng();

    rng.fill_bytes(&mut salt);

    salt
}

fn encrypt_helper(plaintext: &[u8], passphrase: &str, rounds: u32) -> String {
    let salt = new_salt();
    let key = AesHmacSha2Key::from_passphrase(passphrase, rounds, &salt);

    encrypt_with_key(plaintext, &key, &salt, rounds)
}

fn encrypt_with_key(
    plaintext: &[u8],
    key: &AesHmacSha2Key,
    salt: &[u8; SALT_SIZE],
    rounds: u32,
) -> String {
    let (ciphertext, initialization_vector) = key.encrypt(plaintext.to_owned());

    let mut payload = [
        VERSION.to_be_bytes().as_slice(),
        salt,
        &initialization_vector,
        rounds.to_be_bytes().as_slice(),
        &ciphertext,
    ]
    .concat();

    let mac = key.create_mac_tag(&payload);
    payload.extend(mac.as_bytes());

    base64_encode(payload)
}

fn decrypt_helper(ciphertext: &str, passphrase: &str) -> Result<String, KeyExportError> {
    let payload = Payload::parse(ciphertext)?;
    let key = AesHmacSha2Key::from_passphrase(passphrase, payload.rounds, &payload.salt);

    payload.decrypt(&key)
}

/// A key export's payload, decoded, before its MAC is checked.
struct Payload {
    decoded: Vec<u8>,
    salt: [u8; SALT_SIZE],
    iv: [u8; IV_SIZE],
    mac: [u8; MAC_SIZE],
    rounds: u32,
    ciphertext_start: usize,
    ciphertext_end: usize,
}

impl Payload {
    fn parse(ciphertext: &str) -> Result<Self, KeyExportError> {
        let decoded = base64_decode(ciphertext)?;

        let mut decoded = Cursor::new(decoded);

        let mut salt = [0u8; SALT_SIZE];
        let mut iv = [0u8; IV_SIZE];
        let mut mac = [0u8; MAC_SIZE];

        let version = decoded.read_u8()?;
        decoded.read_exact(&mut salt)?;
        decoded.read_exact(&mut iv)?;

        let rounds = decoded.read_u32::<BigEndian>()?;
        let ciphertext_start = decoded.position() as usize;

        decoded.seek(SeekFrom::End(-32))?;
        let ciphertext_end = decoded.position() as usize;

        decoded.read_exact(&mut mac)?;

        let decoded = decoded.into_inner();

        if version != VERSION {
            return Err(KeyExportError::UnsupportedVersion);
        }

        Ok(Self { decoded, salt, iv, mac, rounds, ciphertext_start, ciphertext_end })
    }

    fn decrypt(mut self, key: &AesHmacSha2Key) -> Result<String, KeyExportError> {
        key.verify_mac(&self.decoded[0..self.ciphertext_end], &self.mac)
            .map_err(|_| KeyExportError::InvalidMac)?;

        let ciphertext = &mut self.decoded[self.ciphertext_start..self.ciphertext_end];
        let plaintext = key.decrypt(ciphertext.to_owned(), &self.iv);
        let ret = String::from_utf8(plaintext);

        Ok(ret?)
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod proptests {
    use proptest::prelude::*;

    use super::{decrypt_helper, encrypt_helper};

    proptest! {
        #[test]
        fn proptest_encrypt_cycle(plaintext in prop::string::string_regex(".*").unwrap()) {
            let plaintext_bytes = plaintext.clone().into_bytes();

            let ciphertext = encrypt_helper(&plaintext_bytes, "test", 1);
            let decrypted = decrypt_helper(&ciphertext, "test").unwrap();

            prop_assert!(plaintext == decrypted);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::Cursor,
    };

    use matrix_sdk_test::async_test;
    use ruma::{room_id, user_id};

    use super::{
        KeyExportError, base64_decode, decrypt_helper, decrypt_room_key_export,
        decrypt_room_key_export_with, encrypt_helper, encrypt_room_key_export,
        encrypt_room_key_export_with,
    };
    use crate::{
        RoomKeyImportResult, error::OlmResult,
        machine::test_helpers::get_prepared_machine_test_helper,
    };

    const PASSPHRASE: &str = "1234";

    const TEST_EXPORT: &str = "\
        -----BEGIN MEGOLM SESSION DATA-----\n\
        Af7mGhlzQ+eGvHu93u0YXd3D/+vYMs3E7gQqOhuCtkvGAAAAASH7pEdWvFyAP1JUisAcpEo\n\
        Xke2Q7Kr9hVl/SCc6jXBNeJCZcrUbUV4D/tRQIl3E9L4fOk928YI1J+3z96qiH0uE7hpsCI\n\
        CkHKwjPU+0XTzFdIk1X8H7sZ+MD/2Sg/q3y8rtUjz7uEj4GUTnb+9SCOTVmJsRfqgUpM1CU\n\
        bDLytHf1JkohY4tWEgpsCc67xdzgodjr12qYrfg/zNm3LGpxlrffJknw4rk5QFTj4kMbqbD\n\
        ZZgDTni+HxRTDGge2J620lMOiznvXX+H09Rwruqx5aJvvaaKd86jWRpiO2oSFqHn4u5ONl9\n\
        41uzm62Sj0eIm6ZbA9NQs87jQw4LxsejhZVL+NdjIg80zVSBTWhTdo0DTnbFSNP4ReOiz0U\n\
        XosOF8A5T8Vdx2nvA0GXltfcHKVKQYh/LJAkNQ7P9UYL4ae/5TtQZkhB1KxCLTRWqADCl53\n\
        uBMGpG53EMgY6G6K2DEIOkcv7sdXQF5WpemiSWZqJRWj+cjfs9BpCTbkp/rszWFl2TniWpR\n\
        RqIbT2jORlN4rTvdtF0F4z1pqP4qWyR3sLNTkXm9CFRzWADNG0RDZKxbCoo6RPvtaCTfaHo\n\
        SwfvzBS6CjfAG+FOugpV48o7+XetaUUPZ6/tZSPhCdeV8eP9q5r0QwWeXFogzoNzWt4HYx9\n\
        MdXxzD+f0mtg5gzehrrEEARwI2bCvPpHxlt/Na9oW/GBpkjwR1LSKgg4CtpRyWngPjdEKpZ\n\
        GYW19pdjg0qdXNk/eqZsQTsNWVo6A\n\
        -----END MEGOLM SESSION DATA-----\
    ";

    fn export_without_headers() -> String {
        TEST_EXPORT.lines().filter(|l| !l.starts_with("-----")).collect()
    }

    #[test]
    fn test_decode() {
        let export = export_without_headers();
        base64_decode(export).unwrap();
    }

    #[test]
    fn test_encrypt_decrypt() {
        let data = "It's a secret to everybody";
        let bytes = data.to_owned().into_bytes();

        let encrypted = encrypt_helper(&bytes, PASSPHRASE, 10);
        let decrypted = decrypt_helper(&encrypted, PASSPHRASE).unwrap();

        assert_eq!(data, decrypted);
    }

    #[async_test]
    async fn test_session_encrypt() {
        let user_id = user_id!("@alice:localhost");
        let (machine, _) = get_prepared_machine_test_helper(user_id, false).await;
        let room_id = room_id!("!test:localhost");

        machine.create_outbound_group_session_with_defaults_test_helper(room_id).await.unwrap();
        let export = machine.store().export_room_keys(|s| s.room_id() == room_id).await.unwrap();

        assert!(!export.is_empty());

        let encrypted = encrypt_room_key_export(&export, "1234", 1).unwrap();
        let decrypted = decrypt_room_key_export(Cursor::new(encrypted), "1234").unwrap();

        for (exported, decrypted) in export.iter().zip(decrypted.iter()) {
            assert_eq!(exported.session_key.to_base64(), decrypted.session_key.to_base64());
        }

        assert_eq!(
            machine.store().import_exported_room_keys(decrypted, |_, _| {}).await.unwrap(),
            RoomKeyImportResult::new(0, 1, BTreeMap::new())
        );
    }

    #[async_test]
    async fn test_importing_better_session() -> OlmResult<()> {
        let user_id = user_id!("@alice:localhost");

        let (machine, _) = get_prepared_machine_test_helper(user_id, false).await;
        let room_id = room_id!("!test:localhost");
        let session = machine.create_inbound_session_test_helper(room_id).await?;

        let export = vec![session.export_at_index(10).await];

        let keys = RoomKeyImportResult::new(
            1,
            1,
            BTreeMap::from([(
                session.room_id().to_owned(),
                BTreeMap::from([(
                    session.sender_key().to_base64(),
                    BTreeSet::from([session.session_id().to_owned()]),
                )]),
            )]),
        );

        assert_eq!(machine.store().import_exported_room_keys(export, |_, _| {}).await?, keys);

        let export = vec![session.export_at_index(10).await];
        assert_eq!(
            machine.store().import_exported_room_keys(export, |_, _| {}).await?,
            RoomKeyImportResult::new(0, 1, BTreeMap::new())
        );

        let better_export = vec![session.export().await];

        assert_eq!(
            machine.store().import_exported_room_keys(better_export, |_, _| {}).await?,
            keys
        );

        let another_session = machine.create_inbound_session_test_helper(room_id).await?;
        let export = vec![another_session.export_at_index(10).await];

        let keys = RoomKeyImportResult::new(
            1,
            1,
            BTreeMap::from([(
                another_session.room_id().to_owned(),
                BTreeMap::from([(
                    another_session.sender_key().to_base64(),
                    BTreeSet::from([another_session.session_id().to_owned()]),
                )]),
            )]),
        );

        assert_eq!(machine.store().import_exported_room_keys(export, |_, _| {}).await?, keys);

        Ok(())
    }

    #[test]
    fn test_real_decrypt() {
        let reader = Cursor::new(TEST_EXPORT);
        let imported =
            decrypt_room_key_export(reader, PASSPHRASE).expect("Can't decrypt key export");
        assert!(!imported.is_empty())
    }

    /// The key derivation of the spec, as a caller of the `_with` functions
    /// would give it, recording what it was asked for.
    fn pbkdf2_derivation<'a>(
        passphrase: &'static str,
        asked: &'a std::sync::Mutex<Option<(Vec<u8>, u32)>>,
    ) -> impl FnOnce(Vec<u8>, u32) -> std::future::Ready<Result<Vec<u8>, String>> + 'a {
        move |salt, rounds| {
            *asked.lock().unwrap() = Some((salt.clone(), rounds));
            let mut expanded = vec![0u8; 64];
            pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha512>>(
                passphrase.as_bytes(),
                &salt,
                rounds,
                &mut expanded,
            )
            .unwrap();
            std::future::ready(Ok(expanded))
        }
    }

    #[async_test]
    async fn test_real_decrypt_with_derivation() {
        let asked = std::sync::Mutex::new(None);
        let imported = decrypt_room_key_export_with(
            Cursor::new(TEST_EXPORT),
            pbkdf2_derivation(PASSPHRASE, &asked),
        )
        .await
        .expect("Can't decrypt key export");

        // The derivation is asked for the salt and the rounds the export
        // names: the 16 bytes after the version, and the 4 after the IV.
        let decoded = base64_decode(export_without_headers()).unwrap();
        let rounds = u32::from_be_bytes(decoded[33..37].try_into().unwrap());
        assert_eq!(asked.lock().unwrap().take(), Some((decoded[1..17].to_vec(), rounds)));

        let expected = decrypt_room_key_export(Cursor::new(TEST_EXPORT), PASSPHRASE).unwrap();
        let ids = |keys: &[crate::olm::ExportedRoomKey]| {
            keys.iter().map(|k| k.session_id.clone()).collect::<Vec<_>>()
        };
        assert_eq!(ids(&imported), ids(&expected));
    }

    #[async_test]
    async fn test_session_encrypt_with_derivation() {
        let user_id = user_id!("@alice:localhost");
        let (machine, _) = get_prepared_machine_test_helper(user_id, false).await;
        let room_id = room_id!("!test:localhost");

        machine.create_outbound_group_session_with_defaults_test_helper(room_id).await.unwrap();
        let export = machine.store().export_room_keys(|s| s.room_id() == room_id).await.unwrap();

        let asked = std::sync::Mutex::new(None);
        let encrypted =
            encrypt_room_key_export_with(&export, 1000, pbkdf2_derivation(PASSPHRASE, &asked))
                .await
                .unwrap();
        let (salt, rounds) = asked.lock().unwrap().take().unwrap();
        assert_eq!((salt.len(), rounds), (16, 1000));

        // What the derivation made is what the passphrase alone opens.
        let decrypted = decrypt_room_key_export(Cursor::new(encrypted), PASSPHRASE).unwrap();
        for (exported, decrypted) in export.iter().zip(decrypted.iter()) {
            assert_eq!(exported.session_key.to_base64(), decrypted.session_key.to_base64());
        }
        assert_eq!(export.len(), decrypted.len());
    }

    #[async_test]
    async fn test_failed_or_wrong_derivation() {
        let failed =
            decrypt_room_key_export_with(Cursor::new(TEST_EXPORT), |_, _| async {
                Err("no WebCrypto here".to_owned())
            })
            .await;
        assert!(matches!(failed, Err(KeyExportError::KeyDerivation(m)) if m == "no WebCrypto here"));

        let short =
            decrypt_room_key_export_with(Cursor::new(TEST_EXPORT), |_, _| async {
                Ok(vec![0u8; 32])
            })
            .await;
        assert!(matches!(short, Err(KeyExportError::KeyDerivation(_))));

        let wrong =
            decrypt_room_key_export_with(Cursor::new(TEST_EXPORT), |_, _| async {
                Ok(vec![7u8; 64])
            })
            .await;
        assert!(matches!(wrong, Err(KeyExportError::InvalidMac)));

        let refused = encrypt_room_key_export_with(&[], 10, |_, _| async {
            Err("no WebCrypto here".to_owned())
        })
        .await;
        assert!(matches!(refused, Err(KeyExportError::KeyDerivation(_))));
    }
}
