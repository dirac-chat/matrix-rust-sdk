`CrossSigningResetHandle::auth` returns the homeserver's next question of a
user-interactive authentication to the caller, instead of sending the same
answer again every half second until it times out. Only OAuth 2.0 approval is
polled.
