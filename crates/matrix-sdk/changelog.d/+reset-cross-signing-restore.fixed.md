`Encryption::reset_cross_signing()` and `Recovery::reset_identity()` now put
the current identity back if the reset doesn't go through: when the upload of
the new keys fails, when `CrossSigningResetHandle::auth()` returns an error,
for example because of a wrong password, or when the reset is canceled.
Previously the device kept the private keys of the new identity, which the
homeserver never accepted, and took that identity for its own: a device with
cross-signing keys was no longer verified and couldn't verify others, and one
without them saw the account's other devices as unverified.
