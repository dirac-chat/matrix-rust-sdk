`Recovery::confirm_key()` makes the new recovery key the default one only if
it reads every secret the old key holds, and the key backup is still the one
the new key was made for. Otherwise it drops the change and keeps the old
key, returning `RecoveryError::StagedKeyIncomplete` or
`RecoveryError::BackupChangedElsewhere`. A new key that recovered less than
the old one, or that held the key of a backup another client had replaced,
used to be made the default all the same.
