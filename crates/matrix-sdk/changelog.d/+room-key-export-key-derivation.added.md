Add `Encryption::export_room_keys_to_string_with()` and
`Encryption::import_room_keys_from_string_with()`, which take the key
derivation of a key export from the caller, for example the platform's own
PBKDF2 where running it on the client's thread would stall the client.
