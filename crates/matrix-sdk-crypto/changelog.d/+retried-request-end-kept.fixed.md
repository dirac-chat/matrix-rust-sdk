An in-room verification request set aside until its sender's keys arrived is
protected from the moment a retry takes it out of the queue until it is taken
in or set aside again: an end that comes in between is kept however many
others follow, and a request whose end came is not set aside again.
