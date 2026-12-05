`Backups::restore_current()` reads and stores the backup's room keys in
batches, announcing each batch and letting the thread's other tasks run in
between, and `BackupRestore` names the version the keys came from.
