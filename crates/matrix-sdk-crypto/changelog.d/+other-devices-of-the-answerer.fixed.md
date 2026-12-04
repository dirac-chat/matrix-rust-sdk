Once one device of another user answered our in-room request, the events their
other devices send for it are not taken for it. A device of theirs that
answered too, before it could read the first answer, goes on with a
verification of its own; its key, MAC or cancel used to end ours, which the
device that answered could have finished. `own_sending_device()` is now
`sending_device()`, which tells the device that sent an event in anyone's
name, and `OlmMachine::receive_verification_event_from()` takes it for every
sender.
