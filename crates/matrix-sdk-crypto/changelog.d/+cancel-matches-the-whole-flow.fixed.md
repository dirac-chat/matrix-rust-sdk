A verification cancel sent to our device no longer ends a request in a room
whose event ID is the cancel's transaction ID: a cancel is matched by the
whole flow, as a ready or a done is.
