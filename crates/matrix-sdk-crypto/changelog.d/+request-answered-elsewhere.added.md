An in-room request from another user ends here, sending nothing, when another
device of ours accepts it, begins a method with the user who asked, cancels it
or finishes it, as the room's order has it: `VerificationRequest::ended_elsewhere()`
says which device did what. `OlmMachine::receive_verification_event_from()`
takes the device of ours that sent an event, which `own_sending_device()` tells
from how the event was encrypted; a plaintext event in our name counts only in
a room known not to be encrypted. An answer that comes after this device's own
in the room is the spare one and changes nothing, and once a method began here
with the user who asked, nothing ends it. A request that ended so is canceled
with `m.accepted`, by the other side, also one that is set aside or being
taken in, and another request from the same user is no longer canceled with
it. A passive request, which another device of ours answered, also ends when
the user who asked cancels it, when it is canceled here or when it times out,
still sending nothing: it used to stay ongoing.
