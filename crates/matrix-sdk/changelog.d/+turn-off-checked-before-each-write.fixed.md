`Recovery::disable()` and `Recovery::resume_disable()` read the default key
and the key backup again before every write, stop when another client set
recovery or a backup up meanwhile, delete only the backup version they
decided on, and empty only the key they turn off and the secrets no other key
holds.
