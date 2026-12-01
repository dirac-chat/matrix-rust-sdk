`VerificationRequest::scan_qr_code` now cancels the verification with
`m.key_mismatch` when the scanned code names other keys than the ones known, or
is of a kind that does not fit the two sides, instead of leaving the request
waiting for another code.
