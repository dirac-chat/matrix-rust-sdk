Add `VerificationRequest::answered_elsewhere()`: another device of ours took
up or ended a request, which the caller made sure of. A request not answered
yet, or one we accepted that the user who asked took up with that device
instead, ends as cancelled with `m.accepted`, by them. Nothing is sent, now or
when it would have timed out, and another request from the same user is no
longer cancelled with it. A passive request, which another device of ours
answered, also ends when the user who asked cancels it, when it is cancelled
here or when it times out, still sending nothing: it used to stay ongoing.
