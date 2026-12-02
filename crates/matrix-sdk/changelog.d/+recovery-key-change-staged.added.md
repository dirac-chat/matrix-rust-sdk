`Recovery::stage_key()` stores every secret under a new recovery key beside the
one in use, which keeps working; `Recovery::confirm_key()` makes the new key the
default and removes the old key's copies and description, `Recovery::abandon_key()`
drops the new one, and `Recovery::resume_key_change()` finishes or drops a change
an exit interrupted, by what the server holds as the default key. A change is
recorded in the crypto store before anything is uploaded.
`CreateStore::staged()`, `SecretStorage::make_default()` and
`SecretStorage::retire_key()` are the steps they use.
`SecretStorage::retire_key()` keeps the key's description while one of the
secrets is held under that key alone.
