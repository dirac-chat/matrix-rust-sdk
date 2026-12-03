The `OlmMachine` keeps the account's own cross-signing identities in a kept
set in the crypto store, for 90 days: those uploaded or about to be, see
`UncommittedCrossSigningReset::keep()` and `OlmMachine::keep_own_identity()`,
and the one in use whenever another replaces or clears it, or keys are
imported over it. On each
`/keys/query` answer about our own user, the kept keys of the identity it
serves are put in use; another identity clears the keys in use, as before,
after they are kept. `OlmMachine::identity_uploaded()` notes that the
homeserver took an identity, and `OlmMachine::settle_kept_identities()` drops
the ones kept before it once two answers served it. Also add
`UncommittedCrossSigningReset::master_key()` and `owe_signatures()`,
`OlmMachine::kept_identity()`, `has_other_kept_identities()`,
`installed_master_key()`, `owed_reset_signatures()`, `reset_signatures_uploaded()` and
`mark_own_keys_as_outdated()`.
