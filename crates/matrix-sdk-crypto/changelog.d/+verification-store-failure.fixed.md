A SAS or QR code verification whose result cannot be stored ends: it and its
request are cancelled with the code `chat.dirac.store_failed`, which is sent
to the other side, and nothing shows as verified meanwhile, as the trust is
marked on copies until it is saved. The trust is checked and saved under the
lock key query answers take, so an identity reset served meanwhile is not
written over. `Sas::cancel_again()` and `QrVerification::cancel_again()` give
a cancel this side sent once more, under a new transaction ID; the
`matrix-sdk` crate's `cancel()` and `mismatch()` send it when cancelling
again, so a cancel whose sending failed can be retried.
