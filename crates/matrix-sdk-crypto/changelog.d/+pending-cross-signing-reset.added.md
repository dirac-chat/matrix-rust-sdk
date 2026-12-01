Add `UncommittedCrossSigningReset::save_pending()`, `discard()` and
`master_key()`, `OlmMachine::pending_cross_signing_reset()`, to keep the new
identity of a cross-signing reset in the store while its keys are uploaded,
and `OlmMachine::mark_own_keys_as_outdated()`.
