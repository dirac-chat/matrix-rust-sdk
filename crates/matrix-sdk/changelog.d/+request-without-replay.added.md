Add `RequestConfig::no_replay()`: a request sent with it goes out once. It is
not retried, and not sent again after its access token was refreshed: the
error that asked for the refresh is returned instead.
