A device that missed another client's change to the key backup no longer acts
on what it knew: `Recovery::stage_key()` refuses with
`RecoveryError::BackupChangedElsewhere` when the key the device stores belongs
to another backup than the server's current one. `Backups::follow_server()`
stops using a backup another client deleted or replaced, and takes up again a
current backup whose key the device stores. The default secret storage key
event is handled raw, so that one another client emptied to turn recovery off
updates the recovery state at once.
