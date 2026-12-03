A reset the user starts while an earlier one is pending, whose keys may have
reached the homeserver, no longer replaces the earlier one's new identity in
the store before it is committed: a reset canceled at the password prompt left
the device without the only private keys of the identity the homeserver had.
A `/keys/query` response commits whichever pending reset it serves.
