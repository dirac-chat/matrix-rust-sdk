`Encryption::retire_replaced_identities()` takes the master key of the
identity the reset put in use, and erases nothing once another identity is
in use. Archived copies of an identity are forgotten when secret storage is
imported, for exactly the keys read back.
