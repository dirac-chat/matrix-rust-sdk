`Encryption::bootstrap_cross_signing()`, and with it the automatic setup of a
first identity at start, settles a pending identity reset whose keys may have
reached the homeserver first, and sets up nothing while it stays unsettled:
the identity it set up replaced the pending one, which held the only private
keys of the identity the homeserver may have.
