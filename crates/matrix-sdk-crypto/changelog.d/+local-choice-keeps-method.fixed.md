`VerificationRequest::start_sas()` and `VerificationRequest::scan_qr_code()`
no longer replace a method already under way: once emoji are being compared,
or a code was scanned on either side, they return `None`. A QR code that this
side shows and nobody scanned yet can still be replaced.
