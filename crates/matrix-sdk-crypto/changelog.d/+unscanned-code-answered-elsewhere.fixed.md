`VerificationRequest::answered_elsewhere()` also ends a request that shows a QR
code of ours nobody scanned, with its code, sending nothing. A code made, or a
start from the other side looked at, while the request ended is no longer
shown or taken up: the state is checked again under the lock that commits it.
