Add `Encryption::receive_room_verification_event`, to take in a verification
request that was read from a room's history rather than received in a sync,
such as one sent to the user before they joined the room.
