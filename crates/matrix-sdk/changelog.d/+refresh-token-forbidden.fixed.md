A homeserver that refuses a refresh token with a 403 and `M_FORBIDDEN`, as
Tuwunel does for a token it doesn't know, signs the user out again:
`SessionChange::UnknownToken` is broadcast, as for a 401 and `M_UNKNOWN_TOKEN`.
