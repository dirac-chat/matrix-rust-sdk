`SasVerification::cancel()`, `SasVerification::mismatch()` and
`QrVerification::cancel()` called again send the first cancel once more, so a
cancel whose sending failed can be retried.
