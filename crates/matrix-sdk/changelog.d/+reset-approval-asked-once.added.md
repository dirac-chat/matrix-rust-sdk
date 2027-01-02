`CrossSigningResetHandle::auth_once()` asks the homeserver a single time whether
the user approved the reset of the identity, instead of twice a second for up to
two minutes.
