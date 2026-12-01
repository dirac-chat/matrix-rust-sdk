A homeserver that refuses a refresh token with a 403 and `M_FORBIDDEN`, as
Tuwunel does for a token it doesn't know, signs the user out again once
`GET /account/whoami` confirms that the access token is unknown too (a 401 and
`M_UNKNOWN_TOKEN` without `soft_logout`): `SessionChange::UnknownToken` is
broadcast and the request fails with that answer. Any other answer, as from a
proxy or an access rule in front of the homeserver, or none within a short,
single attempt, keeps the session. The question is asked while the refresh
lock is held, so the requests that wait on one refresh share its answer, and
the rejection of one refresh is broadcast once.
