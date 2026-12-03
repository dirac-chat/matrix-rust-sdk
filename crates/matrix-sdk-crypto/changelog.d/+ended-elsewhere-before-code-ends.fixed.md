When another device of ours answers a request that shows a QR code nobody
scanned, `VerificationRequest::ended_elsewhere()` says so by the time the code
is seen to end. Requests of a flow another device of ours answered are now
ended in one step with forgetting those set aside for keys, and a request
whose answer from another device of ours came before the request itself is not
taken in.
