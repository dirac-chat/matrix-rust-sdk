A verification in a room no longer waits up to the long-poll timeout at each
step: the replies it sends by itself, and the signatures it uploads, go out
after the sliding sync response that carried its events, not only after the
next response of the connection with the E2EE extension.
