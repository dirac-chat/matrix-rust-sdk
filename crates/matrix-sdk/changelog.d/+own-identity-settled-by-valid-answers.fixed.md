Only an answer whose own identity passes the checks changes which of the
account's identities is in use. `Encryption::bootstrap_cross_signing()` leaves
archiving the identity it uploads to the crypto crate, which archives it
before the upload.
