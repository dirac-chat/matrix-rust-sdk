A reset whose keys may have reached the homeserver is no longer forgotten when
the answers to the key queries leave the user's own identity out: such answers
settle nothing. A new reset the user starts replaces the pending one with its
own; one that cannot query the homeserver, such as offline, fails instead.
