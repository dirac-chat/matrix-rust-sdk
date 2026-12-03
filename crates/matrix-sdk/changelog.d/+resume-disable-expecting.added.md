Add `Recovery::resume_disable_expecting()`: finishes a turn off that stopped
half way only while the homeserver's backup is still the one the user was
told would be deleted, or none. Otherwise nothing is done, the turn off is
kept for later, and `RecoveryError::BackupNotExpected` is returned.
