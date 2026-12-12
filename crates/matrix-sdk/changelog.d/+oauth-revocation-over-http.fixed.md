`OAuth::logout()` revokes the refresh token too, and first. An access token that
has run out ends nothing, and Matrix Authentication Service answers its
revocation as done: the session stayed. It also ends the session at a homeserver
that is reached over plain HTTP, such as one on this machine, whose revocation
endpoint the `oauth2` crate refused.
