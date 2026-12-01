Push actions are computed for the events of a room whose own member event the
homeserver never sent, as Continuwuity does with sliding sync: the localpart of
the user ID is used as the display name, so mentions are counted again.
