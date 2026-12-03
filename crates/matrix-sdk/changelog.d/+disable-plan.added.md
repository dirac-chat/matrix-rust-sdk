Add `Recovery::disable_plan()` and `Recovery::disable_as_planned()`: the plan
says what turning recovery off does, decided from one read of the homeserver's
key backup: which backup version it deletes, or none, and whether it finishes a
turn off that stopped half way. The caller shows it to the user and hands it
back; the turn off reads once more and goes on only if that read decides the
same, and returns the new `RecoveryError::BackupNotExpected` otherwise, with
nothing written. A turn off that stopped deletes the backup it recorded only if
the homeserver still has it, and sends no delete once it is gone. There is no
plan for a backup this device has no key of: `disable_plan()` returns
`RecoveryError::BackupChangedElsewhere` then, as the turn off would.
