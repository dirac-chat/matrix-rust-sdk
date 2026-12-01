A device asks its other devices again for the secrets it misses once it sees
that one of them has signed it. A verification asks for them together with its
last message, and the other device refuses a request that reaches it before
that message, so a device verified with a QR code could end up without the
cross-signing keys or the backup key.
