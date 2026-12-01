An in-room verification request from a device whose keys we don't have yet,
as in a room that was just joined, is no longer dropped: the sender's keys
are queried, and the request is taken in once they arrive.
