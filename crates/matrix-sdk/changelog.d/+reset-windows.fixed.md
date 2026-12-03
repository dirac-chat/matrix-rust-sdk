`CrossSigningResetHandle::auth()` returns `true` when an upload whose answer
was lost turns out to have reached the homeserver, which then serves the new
identity: the reset is done. Whether the new keys may have reached the
homeserver is kept in the crypto store before every upload and cleared only
by a refusal, by the commit once the homeserver serves the new keys, or by a
new reset or setup the user starts, so that cancelling a reset while an
upload is under way, or a restart after one, keeps the new identity until it
is settled; one whose keys never went out is forgotten at the next start. A reset committed a second time no longer records its own
identity as replaced. The signatures of a new identity are sent again at the
next start when the app stopped before they went out. On one device, one
reset at a time starts or uploads its keys, and a newer reset supersedes one
that waits for the user, whose `auth()` then returns `false`.
