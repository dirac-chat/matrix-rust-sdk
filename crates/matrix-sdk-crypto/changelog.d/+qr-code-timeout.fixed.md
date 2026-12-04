A QR code verification times out five minutes after its code was made or
scanned, as a SAS verification does, or at its request's timeout if that
comes first. One that timed out is cancelled when the verification cache is
garbage collected, which `OlmMachine::expire_verifications()` does, and is
never completed: a done or a confirmation of the scan that comes later
cancels it instead. `QrVerification::timed_out()` says whether it did.
