Only a `/keys/query` answer whose own identity passes the checks changes which
of our identities is in use: an answer that serves a master key without a
valid self-signing key changes nothing. Add
`OlmMachine::served_own_master_key()` for the master key of such an answer.
