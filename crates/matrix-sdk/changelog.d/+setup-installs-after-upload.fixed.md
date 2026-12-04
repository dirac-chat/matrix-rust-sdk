`Encryption::bootstrap_cross_signing()` installs a new identity only once the
homeserver took its keys, and only while their attempt is open: a refusal
closes the attempt and leaves nothing in use, and a setup asked for the
homeserver's question uploads the same keys again when called with the
answer. A reset whose upload is answered after its attempt was closed puts
nothing in use either.
