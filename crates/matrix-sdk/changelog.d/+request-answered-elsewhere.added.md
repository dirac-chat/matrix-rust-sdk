`VerificationRequest::answered_elsewhere()` notes that another device of ours
took an in-room request up or ended it, which the caller made sure of: the
request becomes passive, so it can no longer be accepted, and neither a cancel
nor its timing out sends anything into the room.
