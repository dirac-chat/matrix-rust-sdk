A pending identity reset is committed only when `/keys/query` serves the keys
the reset made, as a whole. A response that names its master key with other
subkeys settles nothing, and our own cross-signing keys in it are ignored.
