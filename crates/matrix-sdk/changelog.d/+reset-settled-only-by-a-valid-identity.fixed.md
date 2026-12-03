A pending identity reset whose keys may have reached the homeserver is
forgotten only once `/keys/query` serves another identity of ours that passes
the checks the `OlmMachine` makes before it takes one, twice, a little apart.
An answer that names the pending master key among other keys, or serves a
third identity whose subkeys its master key did not sign, settles nothing, and
the pending reset stays.
