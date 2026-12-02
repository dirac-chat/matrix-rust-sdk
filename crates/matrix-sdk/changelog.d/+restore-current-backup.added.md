`Backups::restore_current()` fetches every room key of the homeserver's
current backup, also of rooms the account is no longer in, after checking
that the backup key the device holds opens that backup, and reports the
keys it imported, those the device held already and those it could not
read, with progress by room key. `Backups::current_backup()` says whether the
device's key opens the current backup and whether the backup is trusted.
