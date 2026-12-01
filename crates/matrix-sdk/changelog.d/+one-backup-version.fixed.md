`Recovery::enable()` and `Recovery::enable_backup()` called at the same time
(for instance recovery enabled right after login, while the backups enabled
after login are being set up) no longer create two backup versions. The
recovery key could then hold the key of one while the other was the
homeserver's latest, and recovering failed with "The backup decryption key
does not match the latest backup version". Whether a backup exists is now
decided under the same lock as its creation.
