No secret, the backup key included, is shared with another device, however
it is trusted, while this device does not sign for the identity the
homeserver serves, and `OlmMachine::signs_for_served_identity()` tells
whether it does. Signatures a verification made before then are not sent.
