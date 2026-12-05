`Backups::restore_current()` takes a `RestorePolicy`: with
`RestorePolicy::Trusted` it restores only a backup that is also trusted. The
version checked is the one downloaded, and the homeserver is asked again,
once the keys arrived, every few batches and at the end, that it still has
that version with the auth data that was checked; otherwise the restore
stops with `RestoreError::Changed`. The answer is kept as bytes and read an
entry at a time (`RestoreError::Malformed` when it is not well formed), and
the keys are decrypted and stored in batches, each announced, with the
thread's other tasks let in between. `BackupRestore` names the version the
keys came from. Keys downloaded from a backup count as backed up only while
that version is the one in use.
With `RestorePolicy::Trusted`, each recheck also evaluates the backup's trust
on this device again, and stops with `RestoreError::Untrusted` once the
signer lost it.
