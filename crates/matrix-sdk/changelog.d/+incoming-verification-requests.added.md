Add `Encryption::incoming_verification_requests()`, a stream of the verification
requests other devices send us, including those decrypted only when their room
key arrived, which no event handler sees.
