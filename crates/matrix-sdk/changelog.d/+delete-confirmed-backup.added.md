Add `Backups::deletion_plan()` and `Backups::delete_as_planned()`: the plan is
the homeserver's current key backup, its version and public key, to show the
user. The delete reads the backup once more and deletes it by its version only
if version and key are the confirmed ones; otherwise nothing is sent, and the
backup there is now comes back in `BackupDeletion::Changed`, to confirm again.
No account data is written. A device a backup was deleted from makes no new one
on its own, also after a restart, until one is set up from it or another device
makes one.
Recovery stays `Enabled` while the server has no backup, and
`Recovery::stage_key()` changes the key of an account whose backup is gone,
for no backup, also on a device that still holds the gone backup's key.
