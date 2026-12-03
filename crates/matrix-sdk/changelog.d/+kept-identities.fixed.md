`Encryption::reset_cross_signing()`, `Recovery::reset_identity()` and
`Encryption::bootstrap_cross_signing()` no longer leave the account without
the private keys of the identity the homeserver has when the answer to an
upload is lost, or when the homeserver serves an outdated identity for a
while. Every identity the device uploads or tries to upload is archived in
the crypto store before the upload, and so is the identity it had in use when
another replaces or clears it. Each `/keys/query` answer about the account's
own user decides on its own which keys are in use, see the crypto crate's
archive: an identity the open attempt did not upload is not trusted again by
an answer alone. Nothing is uploaded again by itself: the uploads are sent
with `RequestConfig::no_replay()`. `CrossSigningResetHandle::auth()` returns
`true` when an upload whose answer was lost turns out to have reached the
homeserver. On one device, one reset or setup at a time starts or uploads its
keys, and a newer reset supersedes one that waits for the user, whose `auth()`
then returns `false`. The signatures of a new identity go out again at the
next start, or after the next query of our own keys, when they did not go out
before. Add `Encryption::identity_archive_state()` and
`Encryption::cancel_identity_attempt()`.
