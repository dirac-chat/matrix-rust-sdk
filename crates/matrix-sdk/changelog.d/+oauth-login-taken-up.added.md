`OAuth::pending_login()` gives what a login with the Authorization Code flow needs
to be finished by another client of the same homeserver, and
`OAuth::resume_login()` takes it up there: an application that ends while the user
is at the authorization server, such as a web page that goes there itself, can go
on with the login. `OAuth::finish_login_into_session()` ends the flow with the
session, for a client of the caller's, and leaves no session on the homeserver if
it fails.
