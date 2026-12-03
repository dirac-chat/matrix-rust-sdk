`UncommittedCrossSigningReset::save_pending()` keeps the identities of the
earlier resets saved as pending, and `OlmMachine::pending_cross_signing_resets()`
returns them all, the oldest first; `pending_cross_signing_reset()` returns the
latest. Committing a pending reset forgets it and the ones saved before it;
`discard()` forgets only its own. Whether the keys of each may have reached
the homeserver is kept with it. The one pending reset an earlier version saved
is moved over.
