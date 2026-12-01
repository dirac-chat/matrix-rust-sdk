Add `encrypt_room_key_export_with()` and `decrypt_room_key_export_with()`,
which take the PBKDF2 key derivation of a key export from the caller, and
`KeyExportError::KeyDerivation` for a derivation that fails.
