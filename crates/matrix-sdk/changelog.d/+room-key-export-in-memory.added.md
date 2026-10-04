Add `Encryption::export_room_keys_to_string()` and
`Encryption::import_room_keys_from_string()`, which export and import room keys
without a file. Unlike `Encryption::export_room_keys()` and
`Encryption::import_room_keys()`, they are also available on WebAssembly.
