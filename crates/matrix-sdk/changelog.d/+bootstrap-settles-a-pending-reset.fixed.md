`Encryption::bootstrap_cross_signing()`, and with it the automatic setup of a
first identity at start, settles a pending identity reset whose keys may have
reached the homeserver first, and sets up no new identity in its place, which
would replace the only private keys of the identity the homeserver may have.
If the homeserver has no identity of ours, the pending reset's keys are
uploaded again, with the authentication data given, and the reset committed:
the app may have stopped before they went out.
