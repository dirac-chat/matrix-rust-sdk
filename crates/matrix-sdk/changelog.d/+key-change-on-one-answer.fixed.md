`Recovery::stage_key()` and `Recovery::restage_backup_key()` record the key
backup from the same answer they compared the stored backup key with, and
`Recovery::confirm_key()` refuses a change whose old key is no longer the
default one with the new `RecoveryError::KeyChangeSuperseded`.
