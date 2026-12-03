An in-room request from another user ends when another device of ours answers,
cancels or finishes it, whether the sync brings that event, the event cache
decrypts it late, or the application hands it over with
`Encryption::receive_room_verification_event()`, which now takes the event's
`EncryptionInfo` and also takes such an event in our own name from any room.
`VerificationRequest::ended_elsewhere()` says what that device did, and
`Encryption::open_room_verification_requests()` lists the in-room requests
still going on here, so that their answers can be read from the homeserver's
relations of the request event and handed over, oldest first.
