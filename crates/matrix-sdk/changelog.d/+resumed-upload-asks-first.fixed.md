Before `Encryption::bootstrap_cross_signing()` uploads the keys of a pending
reset again, it asks the homeserver once more, and uploads them only if the
homeserver serves no identity of ours and the client knows of none: an
identity another device set up after the first answer is no longer replaced.
The upload goes out once, without the client's retries.
