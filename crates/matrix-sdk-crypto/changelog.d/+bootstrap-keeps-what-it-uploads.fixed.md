`OlmMachine::bootstrap_cross_signing()` keeps the identity it makes, or the one
it uploads again, before it returns the request that uploads it, so the
identity kept is always the one uploaded. An existing identity is read in one
step into a copy of its own, so that a key query answered meanwhile can no
longer make what is kept, uploaded and signed differ, or fail the signing.
