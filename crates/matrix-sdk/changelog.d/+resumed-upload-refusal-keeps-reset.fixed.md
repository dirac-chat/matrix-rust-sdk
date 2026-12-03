When `Encryption::bootstrap_cross_signing()` uploads the keys of a pending
reset again and the homeserver refuses them, the reset stays pending as it
was: the earlier upload may have reached the homeserver all the same. The
refusal used to note that the homeserver took none of its keys, and the next
setup made another identity in its place.
