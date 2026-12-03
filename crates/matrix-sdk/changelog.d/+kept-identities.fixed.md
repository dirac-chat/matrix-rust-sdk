`Encryption::reset_cross_signing()`, `Recovery::reset_identity()` and
`Encryption::bootstrap_cross_signing()` no longer leave the account without
the private keys of the identity the homeserver has when the answer to an
upload is lost, or when the homeserver serves an outdated identity for a
while. Every identity the device uploads or tries to upload is kept in the
crypto store, before the upload, and so is the identity it had in use when
another replaces or clears it, for 90 days. Each `/keys/query` answer about
the account's own user decides on its own which keys are in use: the kept
keys of the identity it serves, if any. Nothing is uploaded again by itself.
`CrossSigningResetHandle::auth()` returns `true` when an upload whose answer
was lost turns out to have reached the homeserver. On one device, one reset
or setup at a time starts or uploads its keys, and a newer reset supersedes
one that waits for the user, whose `auth()` then returns `false`. The
signatures of a new identity go out again at the next start, or after the
next query of our own keys, when they did not go out before.
