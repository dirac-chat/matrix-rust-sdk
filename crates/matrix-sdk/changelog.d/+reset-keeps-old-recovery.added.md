`Recovery::stage_key_after_reset()` stages the recovery key of a new
identity beside the old key, which keeps recovering the key backup until the
new key is confirmed, and `Recovery::restage_backup_key()` stores the key of
the backup made for the new identity under it before that.
