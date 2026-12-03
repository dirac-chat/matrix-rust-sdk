Whether a cancellation or a SAS or QR code verification's result wins is
decided once, before anything is stored: a cancel from either side before it
ends the verification and stores nothing, and one after it ends nothing, so
the trust stored and what both sides are told always agree. A result that is
refused, or cannot be stored, leaves the verification open, for the caller to
cancel.
Add `OlmMachine::expire_verifications()`, which ends the verifications that
timed out by the local clock alone; the `matrix-sdk` crate calls it every few
seconds, also while no sync comes, so a verification has one expiry.
