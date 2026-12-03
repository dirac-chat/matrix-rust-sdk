Add `OlmMachine::valid_own_identity()`, which says whether a `/keys/query`
response serves an identity of ours that passes the checks made before one is
taken from a response.
