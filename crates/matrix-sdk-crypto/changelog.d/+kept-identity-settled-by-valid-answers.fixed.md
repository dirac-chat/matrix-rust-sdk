Only a `/keys/query` answer whose own identity passes the checks counts
toward settling the kept identities: an answer that serves a master key without
a valid self-signing key no longer drops the entries kept before a completion.
Add `OlmMachine::served_own_master_key()` for the master key of such an answer.
An entry kept in the same millisecond as a completion now stays.
