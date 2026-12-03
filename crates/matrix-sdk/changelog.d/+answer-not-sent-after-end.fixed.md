`VerificationRequest::accept()`, `accept_with_methods()`, `start_sas()` and
`scan_qr_code()` send nothing if the request ended while the room was made
ready, for example because another device of ours answered it first. In an
encrypted room they make it ready as sending a message does, members synced
and the room key shared, also when the sync has not told the room's
encryption yet. `start_sas()` and `scan_qr_code()` return `None` when nothing
was sent.
