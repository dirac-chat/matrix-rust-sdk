`Backups::delete_as_planned()` deletes no backup whose public key cannot be
read, and returns the new `BackupDeletion::KeyUnreadable`. The pause on
making a backup after one was deleted from this device ends only once the
homeserver serves a backup of another version, also while a backup is
enabled here, not while it still serves the deleted version, whose delete
did not land; `Backups::deleted_here()` tells whether the pause holds.
