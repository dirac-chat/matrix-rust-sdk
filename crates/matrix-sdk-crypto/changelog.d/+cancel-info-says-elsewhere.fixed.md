`VerificationRequest::cancel_info()` now carries what another device of ours
did, if that ended the request, as the request's state does. Add
`VerificationRequest::cancel_again()`, the cancel this side sent, with a new
transaction ID, to send again when the first may not have reached the other
side; `matrix_sdk`'s `VerificationRequest::cancel()` repeated sends it.
