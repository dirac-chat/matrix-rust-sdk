`Encryption::reset_cross_signing()` and `Recovery::reset_identity()` no longer
lose the private parts of the new cross-signing keys when a `/keys/query`
response that is processed after the homeserver has accepted the new keys
still contains the old identity: because the request was sent before, or
because the homeserver doesn't serve the new keys right away. Our own
cross-signing keys in such a response are now ignored.
