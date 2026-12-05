An exported room key whose session ID is not that of its key is refused
(`SessionCreationError::MismatchedSessionId`). A room key received directly
replaces an imported copy with the same session ID whose ratchet does not
connect to it. An import compares and saves its keys under the lock the sync
takes to receive room keys, so that a better copy received meanwhile is kept.
`BackupMachine::import_room_keys_from_backup()` marks keys as backed up only
while the backup they came from is the one in use, decided under the lock
that switching backups takes.
A merge of two copies of a session keeps the better copy on every
attribute: the earlier first known index, direct over imported (a connected
imported ratchet becomes direct with the direct copy's creator data), and the
more trusted sender; a session given twice in one import is merged with the
copy staged so far, and a sender found for a session after it was read is
merged with the copy stored since. An upload's acknowledgment marks a
session backed up only if the stored copy is still the one uploaded.
