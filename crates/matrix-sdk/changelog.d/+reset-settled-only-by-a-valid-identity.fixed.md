A pending identity reset whose keys may have reached the homeserver is no
longer forgotten because of what `/keys/query` returns: it is committed once
the homeserver serves the keys it made, and replaced only by a new reset or
setup the user starts. Another identity of ours that passes the checks the
`OlmMachine` makes is taken, and the pending reset is kept with it, as nothing
in the answer shows which of the two is newer. An identity a reset replaced,
an answer that names the pending master key among other keys, or a third
identity whose subkeys its master key did not sign, settles nothing.
