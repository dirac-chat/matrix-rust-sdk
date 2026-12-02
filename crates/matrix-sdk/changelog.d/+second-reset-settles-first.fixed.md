`Encryption::reset_cross_signing()` settles a pending reset whose keys may
have reached the homeserver before it saves a new one in its place: it is
committed if the homeserver serves its keys, and forgotten only once the
homeserver has served another identity twice. If our keys can't be queried,
the new reset fails. A second reset used to save over the only private keys
of an identity the homeserver may have taken.
