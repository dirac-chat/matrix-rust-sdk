// Changed for Dirac: this file is Dirac's.

//! Keys for what an application keeps encrypted in the account data.
//!
//! Such a key is derived from the private self-signing key, which every
//! verified device of the account holds, so nothing has to be stored or
//! typed for it. The seed itself never leaves this crate. A key is bound to
//! the event type, the form of the event, the account and the identity: it
//! says nothing about the seed or about any other key.

use std::fmt;

use hkdf::Hkdf;
use ruma::UserId;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{CryptoStoreError, store::Store};

const SALT: &[u8] = b"chat.dirac/app-data/v1";

/// A key for one kind of application data of the account, see
/// [`OlmMachine::app_data_key()`](crate::OlmMachine::app_data_key).
pub struct AppDataKey {
    secret: Zeroizing<[u8; 32]>,
    identity: String,
}

impl AppDataKey {
    /// The key itself. It is wiped when the value is dropped.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// The public self-signing key it belongs to, as unpadded base64.
    pub fn identity(&self) -> &str {
        &self.identity
    }
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for AppDataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppDataKey").field("identity", &self.identity).finish_non_exhaustive()
    }
}

/// Why this device has no key for application data now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAppDataKey {
    /// The account has no encryption identity that this device knows of.
    NoIdentity,
    /// The identity is not verified, or did not sign this device.
    Unverified,
    /// The private self-signing key is not here, or is that of another
    /// identity than the account has.
    MissingKey,
}

/// Each part with its length before it, so that no two lists of parts give
/// the same bytes.
fn info(event_type: &str, version: u64, user_id: &UserId, identity: &str) -> Vec<u8> {
    let version = version.to_string();
    let mut info = Vec::new();
    for part in [event_type, &version, user_id.as_str(), identity] {
        let length = u32::try_from(part.len()).expect("A name is shorter than 4 GiB");
        info.extend_from_slice(&length.to_be_bytes());
        info.extend_from_slice(part.as_bytes());
    }
    info
}

fn derive(seed: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(SALT), seed)
        .expand(info, key.as_mut_slice())
        .expect("We can expand to 32 bytes");
    key
}

/// See [`OlmMachine::app_data_key()`](crate::OlmMachine::app_data_key).
pub(crate) async fn app_data_key(
    store: &Store,
    event_type: &str,
    version: u64,
) -> Result<Result<AppDataKey, NoAppDataKey>, CryptoStoreError> {
    let wrapper = store.crypto_store();
    // The identity, its trust and the private key are of one moment.
    let _writes = wrapper.lock_identity_writes().await;
    let user_id = store.user_id();

    let Some(own) = store.get_identity(user_id).await?.and_then(|identity| identity.own()) else {
        return Ok(Err(NoAppDataKey::NoIdentity));
    };
    // A homeserver can serve a device that is new an identity it made up,
    // or sign our own self-signing key with a master key of its own. Only
    // the verification tells.
    let signed = wrapper
        .get_device(user_id, store.device_id())
        .await?
        .is_some_and(|device| !device.is_deleted() && own.inner.is_device_signed(&device));
    if !own.is_verified() || !signed {
        return Ok(Err(NoAppDataKey::Unverified));
    }

    let private = store.private_identity().lock().await.clone();
    let key = private.self_signing_key.lock().await;
    let Some(key) = key.as_ref() else {
        return Ok(Err(NoAppDataKey::MissingKey));
    };
    let served = own.self_signing_key().get_first_key();
    if served.is_none() || key.public_key().get_first_key() != served {
        return Ok(Err(NoAppDataKey::MissingKey));
    }
    let identity = served.expect("checked above").to_base64();
    let secret = derive(&key.seed(), &info(event_type, version, user_id, &identity));
    Ok(Ok(AppDataKey { secret, identity }))
}

#[cfg(test)]
mod tests {
    use ruma::user_id;

    use super::{derive, info};

    /// Made by another implementation: what is encrypted with a key today
    /// must open in every later version.
    #[test]
    fn test_a_fixed_seed_gives_a_fixed_key() {
        let seed = std::array::from_fn(|at| at as u8);
        let identity = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
        let key = |event_type, version, user_id, identity| {
            *derive(&seed, &info(event_type, version, user_id, identity))
        };
        let me = user_id!("@me:example.org");
        let fixed = key("chat.dirac.private", 1, me, identity);
        assert_eq!(
            fixed.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "c9e348ca1ccb500ca3fe870feac4768327f2e1bd98ff284647a5596b3b2dbcb1"
        );
        for other in [
            key("chat.dirac.other", 1, me, identity),
            key("chat.dirac.private", 2, me, identity),
            key("chat.dirac.private", 1, user_id!("@you:example.org"), identity),
            key("chat.dirac.private", 1, me, "another"),
        ] {
            assert_ne!(other, fixed);
        }
    }
}
