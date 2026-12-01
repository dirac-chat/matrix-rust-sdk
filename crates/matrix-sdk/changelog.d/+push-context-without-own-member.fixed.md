`Room::push_context` and `Room::push_condition_room_ctx` no longer return
`None` when our own member event is missing, as with Continuwuity's sliding
sync: the localpart of the user ID is used as the display name, so the events
loaded by back-pagination get push actions and mentions are counted.
