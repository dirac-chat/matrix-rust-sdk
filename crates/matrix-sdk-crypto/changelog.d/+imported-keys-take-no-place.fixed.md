An exported room key whose session ID is not that of its key is refused
(`SessionCreationError::MismatchedSessionId`). A room key received directly
replaces an imported copy with the same session ID whose ratchet does not
connect to it. An import compares and saves its keys under the lock the sync
takes to receive room keys, so that a better copy received meanwhile is kept.
`BackupMachine::import_room_keys_from_backup()` marks keys as backed up only
while the backup they came from is the one in use, decided under the lock
that switching backups takes.
