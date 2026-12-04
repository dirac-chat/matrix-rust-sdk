`OlmMachine::forget_recoverable_identity()` takes the keys read back from
secret storage and erases only archived copies whose every key is one of
them, and the SDK calls it once those keys are imported, not with whatever
identity is installed then. `OlmMachine::retire_replaced_identities()` erases
nothing unless the identity with the given master key is the one installed.
