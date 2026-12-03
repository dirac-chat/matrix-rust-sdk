`VerificationRequest::answered_elsewhere()` notes that another device of ours
took an in-room request up or ended it, which the caller made sure of: the
request ends as cancelled with `m.accepted`, also one we accepted that the
user who asked took up with that device instead, and nothing is sent into the
room, now or when it would have timed out.
