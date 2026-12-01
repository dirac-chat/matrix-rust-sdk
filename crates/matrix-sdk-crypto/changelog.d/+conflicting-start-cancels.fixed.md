A verification start that conflicts with the method already under way, a second
start after a comparison was accepted, a comparison after a QR code was scanned,
or a QR code reciprocation after a comparison was chosen, now cancels the flow
with `m.unexpected_message` instead of being taken up in place of it.
