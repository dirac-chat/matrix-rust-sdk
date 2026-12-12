`LoginWithQrCode::into_session()` and `LoginWithGeneratedQrCode::into_session()`
log in with a QR code up to the session and return it with the secrets the
other device has yet to send, for a client of the caller's that stores the
session before it is used. The caller checks the homeserver before anything is
done there, and a login that fails leaves no session on it.

`cancelled_by()` ends a login or a grant with a QR code, and the other device
is told. A device that waits for the approval of its login hears at once when
the other one's user cancelled, a wrong check code ends the rendezvous session,
and a rendezvous session that is out of reach for less than a minute is asked
again.
