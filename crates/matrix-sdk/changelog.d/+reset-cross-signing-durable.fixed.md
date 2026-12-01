`Encryption::reset_cross_signing()` and `Recovery::reset_identity()` no longer
leave the account without a usable identity when the homeserver accepts the
new cross-signing keys and the client never hears of it, because the app
stopped or the answer was lost: the new identity is saved in the crypto store
before its keys are uploaded, and committed once the homeserver serves it,
after a restart included. The identities a reset replaced are kept in the
store too, so a `/keys/query` response that still has one is ignored after a
restart. A response with another identity, to a request that overlapped the
upload, no longer replaces ours: our own keys are queried again instead.
