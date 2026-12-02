`SecretStore::import_secrets()` takes the backup key from secret storage
also when the cross-signing keys stored there are stale, before it returns
the mismatch. The recovery key of an identity that a reset replaced, whose
new key was not saved yet, still recovers the room keys of the backup it
holds; the mismatch used to return before the backup key was reached.
