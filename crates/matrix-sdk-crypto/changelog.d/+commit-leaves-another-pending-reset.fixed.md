Committing a cross-signing identity, such as the first one
`OlmMachine::bootstrap_cross_signing()` sets up, forgets the pending reset
saved with `UncommittedCrossSigningReset::save_pending()` only if it is the
identity committed.
