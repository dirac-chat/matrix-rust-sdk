`Recovery::disable()` records the default secret storage key and the backup
version it turns off, and `Recovery::resume_disable()` finishes a turn off
that stopped half way only while those are still the account's, or gone; it
returns whether it did. A resumed turn off used to delete the recovery and
backup that another client had set up in the meantime.
