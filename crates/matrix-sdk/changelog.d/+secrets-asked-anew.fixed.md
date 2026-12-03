A device that becomes verified asks its other devices with new requests for the
cross-signing keys it misses, and for the key of the key backup if the
homeserver has a backup that the account has not turned off, also when the
requests the verification made are still waiting for the homeserver's answer:
those may have reached the other devices before they trusted it, and sending
them again reuses their transaction IDs. This includes a device that did not
know its identity yet and learns at once that it is verified, and one that
starts verified while it misses secrets.
