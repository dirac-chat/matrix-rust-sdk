`CrossSigningResetHandle::auth()` and `Encryption::reset_cross_signing()` now
keep the private cross-signing keys of the new identity when the homeserver
has accepted it but the upload of the signatures that follows fails. They
still return the error. Previously the keys could be lost to a key query that
crossed the reset, since they were only put back after a successful upload of
the signatures, and no device held the keys of the account's new identity.
