`UncommittedCrossSigningReset::mark_sent()`, `mark_refused()` and
`may_have_been_sent()` keep in the store whether the keys of a pending reset
may have reached the homeserver.
`UncommittedCrossSigningReset::owe_signatures()` notes the signatures of the
new identity as owed until `OlmMachine::reset_signatures_uploaded()`, and
`OlmMachine::owed_reset_signatures()` returns them again.
