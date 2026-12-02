`Encryption::wait_for_e2ee_initialization_tasks()` lets every caller wait for
the tasks, also several at once. Only the first caller used to wait; a second
one went on at once, and could set up a cross-signing identity alongside the
one the tasks were setting up, leaving the device without the private keys
of the identity the homeserver kept.
