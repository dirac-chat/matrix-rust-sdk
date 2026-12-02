A device that missed another client's change to the key backup no longer acts
on what it knew: `Recovery::disable()` refuses with
`RecoveryError::BackupChangedElsewhere` when the server's current backup is not
the one whose key the device stores, and `Recovery::stage_key()` refuses when
that key belongs to no current backup. `Backups::follow_server()` stops using a
backup another client deleted or replaced, and takes up again a current backup
whose key the device stores. A turn off of recovery that stopped half way is
recorded and finished by `Recovery::resume_disable()`; `Recovery::disabling()`
tells. The default secret storage key event is handled raw, so that one another
client emptied to turn recovery off updates the recovery state at once.
