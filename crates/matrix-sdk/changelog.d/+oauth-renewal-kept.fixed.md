The renewal of an OAuth 2.0 session's access token is as careful as that of a
session of the native Matrix API: the new pair is stored
(`Client::set_refreshed_tokens_store()`) before anything uses it, it honors the
`RefreshGate`, waits long for its answer, is sent again after a failure for a
while, and a definitive refusal is shared by the requests that follow it. A
429 or a 5xx never ends the session, whatever its body says.
