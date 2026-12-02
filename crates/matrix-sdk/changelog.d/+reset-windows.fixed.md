`CrossSigningResetHandle::auth()` returns `true` when an upload whose answer
was lost turns out to have reached the homeserver, which then serves the new
identity: the reset is done. Whether the new keys may have reached the
homeserver is kept in the crypto store before every upload and cleared only
by a refusal or once the homeserver serves an identity, so that cancelling a
reset while an upload is under way, or a restart after one, keeps the new
identity until it is settled; one the homeserver never took is forgotten at
the next start. A reset committed a second time no longer records its own
identity as replaced. The signatures of a new identity are sent again at the
next start when the app stopped before they went out. On one device, one
reset at a time starts or uploads its keys, and a newer reset supersedes one
that waits for the user, whose `auth()` then returns `false`.
