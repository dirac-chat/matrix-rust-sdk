`CrossSigningResetHandle::auth` no longer waits out a homeserver's rate limit
on a user-interactive authentication answer: the limit comes back at once, for
the user to see. OAuth 2.0 approval keeps polling with the client's retries.
