`OlmMachine::request_missing_secrets_anew()` requests the cross-signing keys we
miss, and the key of the key backup if the caller says the account uses one,
with new requests that replace any made earlier, sent or not. A secret is asked
for anew at most once in five minutes, also when it is called several times at
once, and an answer to a replaced request that is already on its way is still
taken. It returns the secrets asked for and, if some it would ask for were
asked for anew too recently, how long until they may be asked for again.
