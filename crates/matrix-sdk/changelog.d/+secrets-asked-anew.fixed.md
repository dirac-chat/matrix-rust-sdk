A device that becomes verified asks its other devices for the secrets it misses
with new requests, also when the requests the verification made are still
waiting for the homeserver's answer: those may have reached the other devices
before they trusted it, and sending them again reuses their transaction IDs. A
device that starts verified while it misses secrets asks for them as well.
