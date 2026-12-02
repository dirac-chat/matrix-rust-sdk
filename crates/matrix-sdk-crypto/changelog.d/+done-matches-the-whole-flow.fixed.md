A `m.key.verification.done` is now taken only by the verification of its own
flow, room included. A done sent in a room for an event whose ID is the
transaction ID of a verification sent to the device, or the other way round,
no longer finishes that verification.
