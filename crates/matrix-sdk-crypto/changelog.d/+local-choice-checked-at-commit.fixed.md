`VerificationRequest::start_sas()` and `scan_qr_code()` check the request
again when they commit: a comparison or a scan made while the request was
cancelled, or while the other side chose another method, is dropped instead
of being taken up.
