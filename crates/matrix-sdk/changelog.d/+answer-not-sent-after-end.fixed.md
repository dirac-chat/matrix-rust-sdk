`VerificationRequest::accept()`, `accept_with_methods()`, `start_sas()` and
`scan_qr_code()` send nothing if the request ended while the room key was
shared, for example because another device of ours answered it first.
