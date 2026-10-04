`Encryption::reset_cross_signing()` and `Recovery::reset_identity()` no longer
lose the private parts of the new cross-signing keys when a `/keys/query`
response for the user's own keys arrives before the homeserver has accepted
the new keys, for example while the reset waits for the user's password. The
response still contains the old identity, so the `OlmMachine` removed the new
private keys, and the device ended up unverified with a new identity it could
not use.
