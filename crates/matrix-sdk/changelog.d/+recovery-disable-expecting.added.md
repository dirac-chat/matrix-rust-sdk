Add `Recovery::disable_expecting()`, which turns recovery off only while the
homeserver has the key backup the caller expects, by version, or none: the
one the user was told would be deleted. If another client set up a backup
since, nothing is turned off, and the new `RecoveryError::BackupNotExpected`
is returned. The backup it deletes is the one the same read found.
