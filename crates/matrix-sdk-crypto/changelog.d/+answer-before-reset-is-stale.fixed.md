A `/keys/query` answer to a request sent before a reset or setup attempt of
our own identity began, or before or while an upload of its keys awaited its
answer, no longer ends the attempt as a conflict, nor puts the identity it
serves for us in the store: our own keys are asked for again. Uploads of new
identity keys hold `OlmMachine::begin_identity_upload()` until answered.
