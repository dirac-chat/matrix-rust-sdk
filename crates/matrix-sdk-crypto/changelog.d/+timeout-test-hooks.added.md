With the `testing` feature, `VerificationRequest::set_creation_time()`,
`Sas::set_creation_time()` and `QrVerification::set_deadline()` make a
verification older, for the tests of its timeout in other crates; the
request's creation time and the QR code verification's deadline are shared
by their copies.
