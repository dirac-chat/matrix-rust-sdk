`OlmMachine::bootstrap_cross_signing()` keeps the identity it makes, or the one
it uploads again, before it returns the request that uploads it, so the
identity kept is always the one uploaded.
