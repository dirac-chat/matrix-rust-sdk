`Encryption::receive_room_verification_event()` takes events only from a
direct chat: a joined room whose only other active member is the one who
asks. It takes a request from that member addressed to the user, and a
cancel or done from either of them, so that a request the same history ends
is known as over; other events are ignored.
